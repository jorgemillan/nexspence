package npm_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/npm"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// An npm proxy whose remote_url carries a path prefix — Artifact Registry's
// https://REGION-npm.pkg.dev/PROJECT/REPO, or any registry that is not served
// from the root of its host. Its packuments advertise tarballs under that
// prefix, on the same host.

// t53Prefix is the path of remote_url in these tests.
const t53Prefix = "/t53-proj/t53-npm"

// upstreamRequest is one request a prefixedUpstream received.
type upstreamRequest struct {
	Method string
	URI    string
	Auth   string
}

// prefixedUpstream is an npm registry served under a path prefix that, like a
// real one, answers only the exact paths it serves: anything else — the
// prefix twice included — is 404.
type prefixedUpstream struct {
	*httptest.Server
	prefix string

	mu         sync.Mutex
	requests   []upstreamRequest
	packuments map[string][]byte
	tarballs   map[string][]byte
}

// prefixUpstream starts a prefixedUpstream. Keys are the raw request path under
// prefix, as the registry sees it: "t53-pkg", "@s%2Fpkg" (a scoped packument is
// asked for once-escaped) and "t53-pkg/-/t53-pkg-1.0.0.tgz". packuments gets
// the upstream's own base (server URL + prefix), the one its dist.tarball URLs
// name. A non-empty user makes every request without that Basic credential 401.
func prefixUpstream(t *testing.T, prefix, user, password string,
	packuments func(base string) map[string]any, tarballs map[string][]byte,
) *prefixedUpstream {
	t.Helper()
	up := &prefixedUpstream{prefix: prefix, tarballs: tarballs}
	up.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.requests = append(up.requests, upstreamRequest{Method: r.Method, URI: r.RequestURI, Auth: r.Header.Get("Authorization")})
		docs, files := up.packuments, up.tarballs
		up.mu.Unlock()

		if user != "" {
			if u, p, ok := r.BasicAuth(); !ok || u != user || p != password {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		key, ok := strings.CutPrefix(r.RequestURI, prefix+"/")
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if doc, ok := docs[key]; ok {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(doc)
			return
		}
		if file, ok := files[key]; ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(file)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(up.Close)

	docs := map[string][]byte{}
	for key, doc := range packuments(up.URL + prefix) {
		b, err := json.Marshal(doc)
		require.NoError(t, err)
		docs[key] = b
	}
	up.mu.Lock()
	up.packuments = docs
	up.mu.Unlock()
	return up
}

// packument is the document the upstream serves under key.
func (u *prefixedUpstream) packument(key string) []byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.packuments[key]
}

// received is every request the upstream has seen so far.
func (u *prefixedUpstream) received() []upstreamRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]upstreamRequest(nil), u.requests...)
}

// t53Packuments is an unscoped and a scoped package, one version each, whose
// tarballs sit under the upstream's base — the shape Artifact Registry serves.
func t53Packuments(base string) map[string]any {
	return map[string]any{
		"t53-pkg": map[string]any{
			"name":      "t53-pkg",
			"dist-tags": map[string]any{"latest": "1.0.0"},
			"time":      map[string]any{"created": "2020-01-01T00:00:00.000Z", "1.0.0": "2020-01-01T00:00:00.000Z"},
			"versions": map[string]any{
				"1.0.0": map[string]any{
					"name": "t53-pkg", "version": "1.0.0",
					"dist": map[string]any{
						"shasum":    "0000000000000000000000000000000000000001",
						"integrity": "sha512-t53pkg",
						"tarball":   base + "/t53-pkg/-/t53-pkg-1.0.0.tgz",
					},
				},
			},
		},
		"@s%2Fpkg": map[string]any{
			"name":      "@s/pkg",
			"dist-tags": map[string]any{"latest": "1.0.0"},
			"time":      map[string]any{"created": "2020-01-01T00:00:00.000Z", "1.0.0": "2020-01-01T00:00:00.000Z"},
			"versions": map[string]any{
				"1.0.0": map[string]any{
					"name": "@s/pkg", "version": "1.0.0",
					"dist": map[string]any{
						"shasum":    "0000000000000000000000000000000000000002",
						"integrity": "sha512-spkg",
						"tarball":   base + "/@s/pkg/-/pkg-1.0.0.tgz",
					},
				},
			},
		},
	}
}

// t53Tarballs are the bytes of the tarballs t53Packuments advertises.
func t53Tarballs() map[string][]byte {
	return map[string][]byte{
		"t53-pkg/-/t53-pkg-1.0.0.tgz": []byte("t53-pkg-1.0.0 tarball bytes"),
		"@s/pkg/-/pkg-1.0.0.tgz":      []byte("@s/pkg-1.0.0 tarball bytes"),
	}
}

// prefixProxySetup mounts an npm proxy "npm-pfx" on remoteURL, with the extra
// proxy_config keys given (minimum_package_age, remote_username, …), and hands
// back the stores so a test can look at what the proxy kept.
func prefixProxySetup(t *testing.T, remoteURL string, extra map[string]any) (*gin.Engine, *testutil.ComponentRepo, *testutil.AssetRepo, *testutil.BlobStore) {
	t.Helper()
	cfg := map[string]any{"remote_url": remoteURL}
	for k, v := range extra {
		cfg[k] = v
	}
	repo := &domain.Repository{
		ID: "npm-pfx", Name: "npm-pfx", Format: "npm",
		Type: domain.TypeProxy, Online: true,
		ProxyConfig: cfg,
	}
	comps := testutil.NewComponentRepo()
	assets := testutil.NewAssetRepo()
	blobs := testutil.NewBlobStore()
	d := formats.Deps{
		Repos:      testutil.NewRepoRepo(repo),
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: comps,
		Assets:     assets,
		BlobStore:  blobs,
		BaseURL:    "http://localhost:8080",
	}
	h := npm.New(d)
	r := gin.New()
	r.Any("/repository/:repoName/*path", func(c *gin.Context) { h.ServeHTTP(c) })
	return r, comps, assets, blobs
}

// serve runs one request against r.
func serve(r *gin.Engine, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// withoutTarballs decodes a packument and drops every versions.*.dist.tarball.
func withoutTarballs(t *testing.T, body []byte) string {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(body, &doc), string(body))
	if versions, ok := doc["versions"].(map[string]any); ok {
		for _, v := range versions {
			if dist, ok := v.(map[string]any)["dist"].(map[string]any); ok {
				delete(dist, "tarball")
			}
		}
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return string(out)
}

// Only dist.tarball may differ between the packument the proxy serves and the
// upstream's: names, versions, dist-tags, time, shasum and integrity are the
// upstream's own.
func TestNPM_ProxyPathPrefix_PackumentFieldsUnchanged(t *testing.T) {
	up := prefixUpstream(t, t53Prefix, "", "", t53Packuments, t53Tarballs())
	r, _, _, _ := prefixProxySetup(t, up.URL+t53Prefix, nil)

	for _, tc := range []struct{ pkg, key string }{
		{"t53-pkg", "t53-pkg"},
		{"@s/pkg", "@s%2Fpkg"},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			w := serve(r, http.MethodGet, "/repository/npm-pfx/"+tc.pkg)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.JSONEq(t, withoutTarballs(t, up.packument(tc.key)), withoutTarballs(t, w.Body.Bytes()))
		})
	}
}

// The cache keeps the upstream's packument byte for byte; dist.tarball is
// rewritten on the way out, so nothing cached depends on remote_url or on the
// public host.
func TestNPM_ProxyPathPrefix_CacheKeepsUpstreamOriginal(t *testing.T) {
	up := prefixUpstream(t, t53Prefix, "", "", t53Packuments, t53Tarballs())
	r, _, assets, blobs := prefixProxySetup(t, up.URL+t53Prefix, nil)

	for _, tc := range []struct{ pkg, key string }{
		{"t53-pkg", "t53-pkg"},
		{"@s/pkg", "@s%2Fpkg"},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			w := serve(r, http.MethodGet, "/repository/npm-pfx/"+tc.pkg)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			asset, err := assets.GetByPath(context.Background(), "npm-pfx", "/"+tc.pkg)
			require.NoError(t, err)
			require.NotNil(t, asset, "the packument is cached")
			rc, _, err := blobs.Get(context.Background(), asset.BlobKey)
			require.NoError(t, err)
			defer func() { _ = rc.Close() }()
			cached, err := io.ReadAll(rc)
			require.NoError(t, err)
			assert.Equal(t, string(up.packument(tc.key)), string(cached))
		})
	}
}

// A proxy is read-only with or without a prefix, and a refused write never
// reaches the upstream.
func TestNPM_ProxyPathPrefix_WritesRejected(t *testing.T) {
	up := prefixUpstream(t, t53Prefix, "", "", t53Packuments, t53Tarballs())
	r, _, _, _ := prefixProxySetup(t, up.URL+t53Prefix, nil)

	for _, target := range []string{
		"/repository/npm-pfx/t53-pkg",
		"/repository/npm-pfx/t53-pkg/-/t53-pkg-1.0.0.tgz",
		"/repository/npm-pfx/@s/pkg",
		"/repository/npm-pfx/@s/pkg/-/pkg-1.0.0.tgz",
	} {
		for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodPatch, http.MethodDelete} {
			w := serve(r, method, target)
			assert.Equal(t, http.StatusMethodNotAllowed, w.Code, "%s %s: %s", method, target, w.Body.String())
		}
	}
	assert.Empty(t, up.received(), "a refused write must not reach the upstream")
}

// The URL the packument advertised before the fix — the prefix inside the
// proxy path — is not tolerated: it is forwarded as is and the upstream, which
// sees its prefix twice, answers 404.
func TestNPM_ProxyPathPrefix_OldPrefixedURLStill404(t *testing.T) {
	up := prefixUpstream(t, t53Prefix, "", "", t53Packuments, t53Tarballs())
	r, _, _, _ := prefixProxySetup(t, up.URL+t53Prefix, nil)

	w := serve(r, http.MethodGet, "/repository/npm-pfx"+t53Prefix+"/t53-pkg/-/t53-pkg-1.0.0.tgz")
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())

	var uris []string
	for _, req := range up.received() {
		uris = append(uris, req.URI)
	}
	assert.Contains(t, uris, t53Prefix+t53Prefix+"/t53-pkg/-/t53-pkg-1.0.0.tgz")
}

// The workaround for a registry under a prefix: remote_url names the host
// alone and the client puts the prefix in its registry URL. The packument
// keeps the whole upstream path in dist.tarball and the tarball serves.
func TestNPM_ProxyWithoutPrefix_PrefixInClientURL(t *testing.T) {
	up := prefixUpstream(t, t53Prefix, "", "", t53Packuments, t53Tarballs())
	r, _, _, _ := prefixProxySetup(t, up.URL, nil)

	tarball := tarballOf(t, r, "npm-pfx", strings.TrimPrefix(t53Prefix, "/")+"/t53-pkg", "192.0.2.1:1234", nil)
	assert.Equal(t, "http://localhost:8080/repository/npm-pfx"+t53Prefix+"/t53-pkg/-/t53-pkg-1.0.0.tgz", tarball)

	w := serve(r, http.MethodGet, strings.TrimPrefix(tarball, "http://localhost:8080"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, string(t53Tarballs()["t53-pkg/-/t53-pkg-1.0.0.tgz"]), w.Body.String())
}
