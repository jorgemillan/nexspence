package oci_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// Google Artifact Registry is a registry at the host root whose image names
// start with <project>/<repo>: a proxy of
// https://europe-docker.pkg.dev/<project>/<repo> must ask for
// /v2/<project>/<repo>/<name>/..., never for /<project>/<repo>/v2/<name>/...,
// which GAR answers with a redirect to a web page.

const rootToken = "root-token"

// rootRegistry is a registry at the host root that serves one image under
// /v2/<prefix without its leading slash>/<image>/. What it answers under
// <prefix>/v2/ is up to the test: GAR redirects it to a web page, a plain
// registry answers 404. It records every request as "METHOD /path", and token
// requests as "token <scope>".
type rootRegistry struct {
	*httptest.Server
	prefix string
	image  string
	// underPath answers <prefix>/v2/ and everything below it. Nil is 404.
	underPath http.HandlerFunc
	// bearer makes the image routes ask for a token, with a challenge that
	// carries no scope.
	bearer bool

	mu   sync.Mutex
	seen []string
	auth []string
}

func newRootRegistry(t *testing.T, reg *rootRegistry) *rootRegistry {
	t.Helper()
	reg.Server = httptest.NewServer(http.HandlerFunc(reg.serve))
	t.Cleanup(reg.Close)
	return reg
}

// remote is the remote_url of a proxy of this registry: host and prefix.
func (reg *rootRegistry) remote() string { return reg.URL + reg.prefix }

// named is the image name the registry knows the proxy's image under.
func (reg *rootRegistry) named(image string) string {
	return strings.TrimPrefix(reg.prefix, "/") + "/" + image
}

func (reg *rootRegistry) serve(w http.ResponseWriter, r *http.Request) {
	entry := r.Method + " " + r.URL.Path
	if r.URL.Path == "/token" {
		entry = "token " + r.URL.Query().Get("scope")
	}
	reg.mu.Lock()
	reg.seen = append(reg.seen, entry)
	reg.auth = append(reg.auth, r.Header.Get("Authorization"))
	reg.mu.Unlock()

	switch {
	case r.URL.Path == "/token":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"` + rootToken + `"}`))
	case r.URL.Path == "/v2/":
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+reg.URL+`/token",service="root-registry"`)
		w.WriteHeader(http.StatusUnauthorized)
	case strings.HasPrefix(r.URL.Path, reg.prefix+"/v2/"):
		if reg.underPath == nil {
			http.NotFound(w, r)
			return
		}
		reg.underPath(w, r)
	case strings.HasPrefix(r.URL.Path, "/v2/"+strings.TrimPrefix(reg.prefix, "/")+"/"):
		if reg.bearer && r.Header.Get("Authorization") != "Bearer "+rootToken {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+reg.URL+`/token",service="root-registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reg.serveImage(w, strings.TrimPrefix(r.URL.Path, "/v2/"+reg.named("")))
	default:
		http.NotFound(w, r)
	}
}

// serveImage answers a route below /v2/<prefix>/.
func (reg *rootRegistry) serveImage(w http.ResponseWriter, rest string) {
	switch rest {
	case reg.image + "/manifests/1", reg.image + "/manifests/2", reg.image + "/manifests/" + digest(pathPrefixManifest):
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", digest(pathPrefixManifest))
		_, _ = w.Write([]byte(pathPrefixManifest))
	case reg.image + "/blobs/" + digest(pathPrefixLayer):
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(pathPrefixLayer))
	case reg.image + "/referrers/" + digest(pathPrefixManifest):
		w.Header().Set("Content-Type", proxyOCIIndexType)
		_, _ = w.Write([]byte(pathPrefixIndex))
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(manifestUnknown))
	}
}

const manifestUnknown = `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`

func (reg *rootRegistry) requests() []string {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return append([]string(nil), reg.seen...)
}

func (reg *rootRegistry) authorizations() []string {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return append([]string(nil), reg.auth...)
}

func (reg *rootRegistry) reset() {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.seen, reg.auth = nil, nil
}

// webPage is where GAR's redirect lands: another host serving HTML. It records
// the Authorization of every request it gets.
type webPage struct {
	*httptest.Server
	mu   sync.Mutex
	auth []string
}

func newWebPage(t *testing.T) *webPage {
	t.Helper()
	page := &webPage{}
	page.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page.mu.Lock()
		page.auth = append(page.auth, r.Header.Get("Authorization"))
		page.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>Artifact Registry</body></html>"))
	}))
	t.Cleanup(page.Close)
	return page
}

func (page *webPage) authorizations() []string {
	page.mu.Lock()
	defer page.mu.Unlock()
	return append([]string(nil), page.auth...)
}

// newGAR is a registry with GAR's shape: <prefix>/v2/... redirects to page.
// GAR sends its web page from another host; net/http keeps an Authorization
// header on a redirect to the same host name on another port, so the page is
// named by another host name.
func newGAR(t *testing.T, page *webPage, bearer bool) *rootRegistry {
	t.Helper()
	landing := strings.Replace(page.URL, "127.0.0.1", "localhost", 1) + "/landing"
	return newRootRegistry(t, &rootRegistry{
		prefix: freshPath("/proj") + "/repo",
		image:  "img",
		bearer: bearer,
		underPath: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, landing, http.StatusFound)
		},
	})
}

// requireImageNameLayout checks that every request but the layout probe and
// the token requests asked for /v2/<prefix>/<image>/..., but for today's
// request that goes first while the layout is provisional: each one of those
// is followed by the same request in the image-name layout, since GAR's web
// page never serves.
func requireImageNameLayout(t *testing.T, reg *rootRegistry, seen []string, image string) {
	t.Helper()
	var asked []string
	for _, s := range seen {
		if s == "GET "+reg.prefix+"/v2/" || strings.HasPrefix(s, "token ") {
			continue
		}
		asked = append(asked, s)
	}
	for i, s := range asked {
		if rest, ok := strings.CutPrefix(s, "GET "+reg.prefix+"/v2/"+image+"/"); ok {
			require.Less(t, i+1, len(asked), "today's request %q not followed by the image-name layout: %v", s, seen)
			require.Equal(t, "GET /v2/"+reg.named(image)+"/"+rest, asked[i+1], "today's request, then the same in the image-name layout: %v", seen)
			continue
		}
		require.True(t, strings.HasPrefix(s, "GET /v2/"+reg.named(image)+"/"), "request %q outside /v2/%s/: %v", s, reg.named(image), seen)
	}
}

func TestProxyManifest_PathPrefix_Shapes(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	repo := pathProxyRepo(gar.remote())
	r, d := setupWithDeps(repo)
	manifestDigest := digest(pathPrefixManifest)

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/"+manifestDigest)
	require.Equal(t, http.StatusOK, w.Code, "by digest: %s", w.Body.String())
	require.Equal(t, pathPrefixManifest, w.Body.String())

	w = registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, "by tag: %s", w.Body.String())
	require.Equal(t, pathPrefixManifest, w.Body.String())

	w = registryRequest(r, http.MethodHead, "/v2/img/manifests/2")
	require.Equal(t, http.StatusOK, w.Code, "HEAD by tag")
	require.Empty(t, w.Body.String())
	require.Equal(t, manifestDigest, w.Header().Get("Docker-Content-Digest"))

	// A tag past metadata_max_age is revalidated, in the same layout.
	stored, err := d.Repos.Get(context.Background(), "proxy")
	require.NoError(t, err)
	stored.ProxyConfig["metadata_max_age"] = 0.000000001
	gar.reset()
	w = registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, "revalidation: %s", w.Body.String())
	require.Equal(t, []string{"GET /v2/" + gar.named("img") + "/manifests/1"}, gar.requests(), "the revalidation asks the image-name layout")

	requireImageNameLayout(t, gar, gar.requests(), "img")
	asset, err := d.Assets.GetByPath(context.Background(), "proxy", "/manifests/img/1")
	require.NoError(t, err)
	require.NotNil(t, asset, "cached under the client's name")
}

// The whole flow, from the probe: one probe, today's request and the
// image-name layout, which confirms; from then on only the image-name layout.
func TestProxyManifest_PathPrefix_OneProbeThenImageNameLayout(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, _ := setupWithDeps(pathProxyRepo(gar.remote()))

	for _, ref := range []string{"1", "2", digest(pathPrefixManifest)} {
		w := registryRequest(r, http.MethodGet, "/v2/img/manifests/"+ref)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", ref, w.Body.String())
	}
	seen := gar.requests()
	assert.Equal(t, []string{
		"GET " + gar.prefix + "/v2/",
		"GET " + gar.prefix + "/v2/img/manifests/1",
		"GET /v2/" + gar.named("img") + "/manifests/1",
		"GET /v2/" + gar.named("img") + "/manifests/2",
	}, seen, "the digest was already cached by the tags")
}

// With the quota full, a manifest is only passed through when the upstream
// serves it by digest — asked in the image-name layout.
func TestProxyManifest_PathPrefix_QuotaDigestCheck(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	repo := pathProxyRepo(gar.remote())
	quota := int64(0)
	repo.QuotaBytes = &quota
	r, d := setupWithDeps(repo)

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, pathPrefixManifest, w.Body.String())
	require.Contains(t, gar.requests(), "GET /v2/"+gar.named("img")+"/manifests/"+digest(pathPrefixManifest))
	requireImageNameLayout(t, gar, gar.requests(), "img")
	keys, err := d.BlobStore.ListKeys(context.Background())
	require.NoError(t, err)
	require.Empty(t, keys)
}

// A legacy tag whose repair fails is served only when the upstream still
// serves its bytes by digest — asked in the image-name layout.
func TestProxyManifest_PathPrefix_RepairBranch(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	repo := pathProxyRepo(gar.remote())
	r, d := setupWithDeps(repo)
	_, err := base.StorePinnedCopy(context.Background(), d, repo, "/manifests/img/1", "application/vnd.oci.image.manifest.v1+json",
		base.Coords{Name: "img", Version: "1"}, []byte(pathPrefixManifest), &domain.Asset{})
	require.NoError(t, err)
	d.Assets.(*testutil.AssetRepo).CreateErr = errors.New("database unavailable")

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, pathPrefixManifest, w.Body.String())
	require.Contains(t, gar.requests(), "GET /v2/"+gar.named("img")+"/manifests/"+digest(pathPrefixManifest))
	requireImageNameLayout(t, gar, gar.requests(), "img")
}

// GAR's shape with the proxy's Basic credential: the web page's host sees the
// probe and today's request, without the credential, and the pull works
// (CA5).
func TestProxyManifest_PathPrefix_GARShape(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, _ := setupWithDeps(withRemoteCredentials(pathProxyRepo(gar.remote())))

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, pathPrefixManifest, w.Body.String())
	require.Equal(t, []string{"", ""}, page.authorizations(), "the probe and today's request, without the credential")
	for i, auth := range gar.authorizations() {
		assert.True(t, strings.HasPrefix(auth, "Basic "), "request %d to remote_url's host carries the credential", i)
	}
}

// A Bearer challenge without a scope: the token is asked for the scope of the
// image-name layout, with the proxy's credential, on remote_url's host (CA10).
func TestProxyManifest_PathPrefix_BearerScope(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, true)
	r, _ := setupWithDeps(withRemoteCredentials(pathProxyRepo(gar.remote())))

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	seen, auth := gar.requests(), gar.authorizations()
	i := indexOf(seen, "token repository:"+strings.ToLower(gar.named("img"))+":pull")
	require.GreaterOrEqual(t, i, 0, "token asked for the image-name scope: %v", seen)
	assert.True(t, strings.HasPrefix(auth[i], "Basic "), "with the proxy's credential")
	assert.Equal(t, "Bearer "+rootToken, auth[len(auth)-1], "the retry carries the token")
	require.Greater(t, len(page.authorizations()), 1, "the probe and today's request reach the page")
	for _, a := range page.authorizations() {
		assert.Empty(t, a, "no credential to another host")
	}
}

// A Docker Hub proxy with the path /library: while provisional, today's
// request goes first with its "library/" fallback, as the base asks; then the
// image-name layout asks for library/nginx once, with no "library/" fallback
// on top, and learns nothing (CA11). The path is the literal /library, so a
// repeated run finds the layout already confirmed and asks the image-name
// layout alone.
func TestProxyManifest_PathPrefix_DockerHubLibrary(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"hub-token"}`))
		case strings.HasPrefix(r.URL.Path, "/library/v2/"):
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/v2/library/"):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(libraryManifest))
		default:
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer hub.Close()
	useFakeUpstream(t, hub.URL)
	taken := func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := seen
		seen = nil
		return got
	}

	r, _ := setupWithDeps(pathProxyRepo("https://registry-1.docker.io/library"))
	w := registryRequest(r, http.MethodGet, "/v2/nginx/manifests/latest")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var manifests []string
	for _, p := range taken() {
		assert.NotContains(t, p, "library/library", "no library/ fallback in the image-name layout")
		if strings.Contains(p, "/manifests/") {
			manifests = append(manifests, p)
		}
	}
	prefixed := "/v2/library/nginx/manifests/latest"
	if len(manifests) > 1 {
		assert.Equal(t, []string{
			"/library/v2/nginx/manifests/latest",
			"/library/v2/library/nginx/manifests/latest",
			prefixed,
		}, manifests, "provisional: today's request and its fallback, as the base, then the image-name layout")
	} else {
		assert.Equal(t, []string{prefixed}, manifests, "confirmed")
	}

	// A Hub proxy without a path still goes through the fallback for a short
	// name nobody has asked for before.
	short := strings.TrimPrefix(freshPath("/short"), "/")
	r, _ = setupWithDeps(hubProxyRepo())
	w = registryRequest(r, http.MethodGet, "/v2/"+short+"/manifests/latest")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	got := taken()
	assert.Contains(t, got, "/v2/"+short+"/manifests/latest")
	assert.Contains(t, got, "/v2/library/"+short+"/manifests/latest")
}

// Before anything is served, a missing image costs two requests (today's,
// then the image-name layout), and the client gets the registry's answer; a
// manifest served in the image-name layout confirms it, and from then on one
// request each (CA17).
func TestProxyManifest_PathPrefix_ConfirmationSequence(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	repoproxy.SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { repoproxy.SetLogger(nil) })

	// A registry at the host root, like registry:2: 404 under <prefix>/v2/.
	reg := newRootRegistry(t, &rootRegistry{prefix: freshPath("/proj") + "/repo", image: "img"})
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))

	w := registryRequest(r, http.MethodGet, "/v2/no/manifests/1")
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		"GET " + reg.prefix + "/v2/no/manifests/1",
		"GET /v2/" + reg.named("no") + "/manifests/1",
	}, reg.requests(), "probe, today's request, then the image-name layout")
	assert.Equal(t, manifestUnknown, w.Body.String(), "the registry's answer, not the web server's 404")

	reg.reset()
	w = registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/img/manifests/1",
		"GET /v2/" + reg.named("img") + "/manifests/1",
	}, reg.requests(), "still provisional: today's request first")
	assert.Equal(t, 1, logs.FilterMessageSnippet("confirmed").Len(), "the confirmation is logged")

	reg.reset()
	w = registryRequest(r, http.MethodGet, "/v2/other/manifests/1")
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, []string{"GET /v2/" + reg.named("other") + "/manifests/1"}, reg.requests(), "no second attempt once confirmed")
}

// GAR does not have the image: the registry's MANIFEST_UNKNOWN reaches the
// client, not a 502 for the web page today's request ends at, and the layout
// stays provisional (CA20).
func TestProxyManifest_PathPrefix_GARMissIsRegistryAnswer(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, _ := setupWithDeps(pathProxyRepo(gar.remote()))

	w := registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	assert.Equal(t, manifestUnknown, w.Body.String())

	gar.reset()
	w = registryRequest(r, http.MethodGet, "/v2/missing/manifests/2")
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, []string{
		"GET " + gar.prefix + "/v2/missing/manifests/2",
		"GET /v2/" + gar.named("missing") + "/manifests/2",
	}, gar.requests(), "still provisional: today's request goes first again")
}

// What is cached is served without a request, the probe included, even with
// the upstream gone (CA6, I5).
func TestProxyManifest_PathPrefix_CacheHitsNeverProbe(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	repo := pathProxyRepo(gar.remote())
	r, d := setupWithDeps(repo)
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)

	// The same cache under a remote_url never probed.
	repo.ProxyConfig["remote_url"] = gar.URL + freshPath("/proj") + "/repo"
	gar.reset()
	for _, target := range []string{"/v2/img/manifests/1", "/v2/img/manifests/" + digest(pathPrefixManifest), "/v2/img/tags/list"} {
		w := registryRequest(r, http.MethodGet, target)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", target, w.Body.String())
	}
	assert.Empty(t, gar.requests(), "no request, no probe")

	gar.Close()
	page.Close()
	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, pathPrefixManifest, w.Body.String())

	asset, err := d.Assets.GetByPath(context.Background(), "proxy", "/manifests/img/1")
	require.NoError(t, err)
	require.NotNil(t, asset)
	assert.Equal(t, "img", componentOf(t, d, "proxy", "img", "1").Name)
}

// Each attempt runs its own token flow: nothing of one reaches the other.
// Today's request goes first and does not serve; the image-name layout does.
func TestProxyManifest_PathPrefix_TokenPerAttempt(t *testing.T) {
	var reg *rootRegistry
	reg = newRootRegistry(t, &rootRegistry{
		prefix: freshPath("/proj") + "/repo",
		image:  "img",
		bearer: true,
		underPath: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == reg.prefix+"/v2/" {
				http.NotFound(w, r)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+rootToken {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+reg.URL+`/token",service="root-registry",scope="repository:today:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(manifestUnknown))
		},
	})
	r, _ := setupWithDeps(withRemoteCredentials(pathProxyRepo(reg.remote())))

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixManifest, w.Body.String())

	seen, auth := reg.requests(), reg.authorizations()
	prefixRoute := "GET /v2/" + reg.named("img") + "/manifests/1"
	todayRoute := "GET " + reg.prefix + "/v2/img/manifests/1"
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		todayRoute, "token repository:today:pull", todayRoute,
		prefixRoute, "token repository:" + reg.named("img") + ":pull", prefixRoute,
	}, seen)
	if len(auth) == 7 {
		assert.True(t, strings.HasPrefix(auth[1], "Basic "))
		assert.Equal(t, "Bearer "+rootToken, auth[3])
		assert.True(t, strings.HasPrefix(auth[4], "Basic "), "the image-name layout starts from the proxy's credential")
		assert.Equal(t, "Bearer "+rootToken, auth[6])
	}
}

// A name with a dot segment, in any spelling, never leaves when remote_url has
// a path, whatever the layout (CA23).
func TestProxyManifest_PathPrefix_DotSegmentsNeverLeave(t *testing.T) {
	names := []string{"..", "a/../b", "a/%2e%2e/b", "%252e%252e/otro-proyecto/img", "../../otro-proyecto/img"}
	for _, layout := range []string{"provisional", "confirmed", "path in front"} {
		t.Run(layout, func(t *testing.T) {
			var reg *rootRegistry
			reg = newRootRegistry(t, &rootRegistry{prefix: freshPath("/proj") + "/repo", image: "img", underPath: func(w http.ResponseWriter, r *http.Request) {
				if layout == "path in front" && r.URL.Path == reg.prefix+"/v2/" {
					w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
					return
				}
				http.NotFound(w, r)
			}})
			r, _ := setupWithDeps(pathProxyRepo(reg.remote()))
			// Settle the layout first.
			settle := "/v2/missing/manifests/1"
			if layout == "confirmed" {
				settle = "/v2/img/manifests/1"
			}
			registryRequest(r, http.MethodGet, settle)
			reg.reset()

			for _, name := range names {
				w := registryRequest(r, http.MethodGet, "/v2/"+name+"/manifests/1")
				assert.GreaterOrEqual(t, w.Code, 400, name)
				assert.Less(t, w.Code, 500, "%s: a client error: %s", name, w.Body.String())
			}
			assert.Empty(t, reg.requests(), "nothing leaves")
		})
	}
}
