package npm_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/npm"
)

func TestRewritePackument_TarballURLs(t *testing.T) {
	// #98: proxied packuments must point dist.tarball at this proxy, not
	// the upstream registry, or npm installs bypass the cache entirely.
	in := []byte(`{
		"name": "lodash",
		"dist-tags": {"latest": "4.17.21"},
		"versions": {
			"4.17.21": {
				"name": "lodash",
				"dist": {
					"shasum": "abc",
					"tarball": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
				}
			},
			"4.17.20": {
				"dist": {"tarball": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}
			}
		}
	}`)
	out := string(npm.RewritePackument(in, "http://localhost:8080/repository/npm-proxy"))

	assert.Contains(t, out, `"tarball":"http://localhost:8080/repository/npm-proxy/lodash/-/lodash-4.17.21.tgz"`)
	assert.Contains(t, out, "lodash-4.17.20.tgz")
	assert.NotContains(t, out, "registry.npmjs.org")
	// Non-dist fields survive the round-trip.
	assert.Contains(t, out, `"shasum":"abc"`)
	assert.Contains(t, out, `"dist-tags"`)
}

func TestRewritePackument_ScopedPackage(t *testing.T) {
	in := []byte(`{"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/@babel/core/-/core-1.0.0.tgz"}}}}`)
	out := string(npm.RewritePackument(in, "http://localhost:8080/repository/npm-proxy"))
	assert.Contains(t, out, "http://localhost:8080/repository/npm-proxy/@babel/core/-/core-1.0.0.tgz")
}

func TestRewritePackument_MalformedBodyUnchanged(t *testing.T) {
	in := []byte("not json at all")
	out := npm.RewritePackument(in, "http://x")
	assert.Equal(t, in, out)
}

func TestNPM_Proxy_Packument_RewritesTarballs(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"name":"left-pad","versions":{"1.3.0":{"dist":{"tarball":"%s/left-pad/-/left-pad-1.3.0.tgz"}}}}`, "https://registry.npmjs.org")
	}))
	defer upstream.Close()

	repo := &domain.Repository{
		ID: "np-rw", Name: "npm-rw", Format: "npm",
		Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": upstream.URL},
	}
	r := setup(repo) // BaseURL: http://localhost:8080

	req := httptest.NewRequest(http.MethodGet, "/repository/npm-rw/left-pad", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, "http://localhost:8080/repository/npm-rw/left-pad/-/left-pad-1.3.0.tgz")
	assert.NotContains(t, body, "registry.npmjs.org")
}

// rewriteBase is the proxy base the RewritePackumentForRemote tests rewrite to.
const rewriteBase = "http://localhost:8080/repository/p"

// rewrittenTarball rewrites a one-version packument whose dist.tarball is
// tarball for a proxy on remoteURL, and returns the dist.tarball it ends with.
func rewrittenTarball(t *testing.T, tarball, remoteURL string) string {
	t.Helper()
	in, err := json.Marshal(map[string]any{
		"name":     "x",
		"versions": map[string]any{"1.0.0": map[string]any{"dist": map[string]any{"tarball": tarball}}},
	})
	require.NoError(t, err)
	var doc struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	require.NoError(t, json.Unmarshal(npm.RewritePackumentForRemote(in, rewriteBase, remoteURL), &doc))
	return doc.Versions["1.0.0"].Dist.Tarball
}

// A registry served under a path prefix (Artifact Registry's /PROJECT/REPO)
// advertises its tarballs under that prefix. The proxy forwards a tarball path
// through remote_url, which already carries the prefix, so the advertised
// proxy URL must not carry it a second time.
func TestRewritePackumentForRemote_StripsPathPrefix(t *testing.T) {
	const remote = "https://h.example/t53-proj/t53-npm"
	for _, tc := range []struct {
		name, remote, tarball, want string
	}{
		{"unscoped", remote, remote + "/t53-pkg/-/t53-pkg-1.0.0.tgz", rewriteBase + "/t53-pkg/-/t53-pkg-1.0.0.tgz"},
		{"scoped", remote, remote + "/@s/pkg/-/pkg-1.0.0.tgz", rewriteBase + "/@s/pkg/-/pkg-1.0.0.tgz"},
		{"scoped, escaped slash", remote, remote + "/@s%2Fpkg/-/pkg-1.0.0.tgz", rewriteBase + "/@s/pkg/-/pkg-1.0.0.tgz"},
		{"remote_url with a trailing slash", remote + "/", remote + "/t53-pkg/-/t53-pkg-1.0.0.tgz", rewriteBase + "/t53-pkg/-/t53-pkg-1.0.0.tgz"},
		{"explicit :443 on the tarball", remote, "https://h.example:443/t53-proj/t53-npm/t53-pkg/-/t53-pkg-1.0.0.tgz", rewriteBase + "/t53-pkg/-/t53-pkg-1.0.0.tgz"},
		{"explicit :443 on remote_url", "https://h.example:443/t53-proj/t53-npm", remote + "/t53-pkg/-/t53-pkg-1.0.0.tgz", rewriteBase + "/t53-pkg/-/t53-pkg-1.0.0.tgz"},
		{"upper-case host", remote, "https://H.EXAMPLE/t53-proj/t53-npm/t53-pkg/-/t53-pkg-1.0.0.tgz", rewriteBase + "/t53-pkg/-/t53-pkg-1.0.0.tgz"},
		{"http tarball on the https host", remote, "http://h.example/t53-proj/t53-npm/t53-pkg/-/t53-pkg-1.0.0.tgz", rewriteBase + "/t53-pkg/-/t53-pkg-1.0.0.tgz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rewrittenTarball(t, tc.tarball, tc.remote))
		})
	}
}

// The prefix is a whole path segment: /npm is the prefix of /npm/npm/-/… (the
// package named "npm") but not of /npmx/….
func TestRewritePackumentForRemote_SegmentBoundary(t *testing.T) {
	const remote = "https://h.example/npm"
	assert.Equal(t, rewriteBase+"/npm/-/npm-1.0.0.tgz",
		rewrittenTarball(t, "https://h.example/npm/npm/-/npm-1.0.0.tgz", remote))
	assert.Equal(t, rewriteBase+"/npmx/a/-/a-1.0.0.tgz",
		rewrittenTarball(t, "https://h.example/npmx/a/-/a-1.0.0.tgz", remote))
}

// A tarball that is not on remote_url's host under its prefix is rewritten as
// it always was: the proxy base plus the tarball's whole path.
func TestRewritePackumentForRemote_OutsidePrefixAsToday(t *testing.T) {
	const remote = "https://h.example/t53-proj/t53-npm"
	for _, tc := range []struct {
		name, remote, tarball, want string
	}{
		{"another host", remote, "https://cdn.example/x/-/x-1.0.0.tgz", rewriteBase + "/x/-/x-1.0.0.tgz"},
		{"same host, outside the prefix", remote, "https://h.example/otro/x/-/x-1.0.0.tgz", rewriteBase + "/otro/x/-/x-1.0.0.tgz"},
		{"no prefix, another host", "https://registry.npmjs.org", "https://cdn.example/x/-/x-1.0.0.tgz", rewriteBase + "/x/-/x-1.0.0.tgz"},
		{"host with a trailing dot", remote, "https://h.example./t53-proj/t53-npm/x/-/x-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/x/-/x-1.0.0.tgz"},
		{"IDN host against its punycode", "https://xn--bcher-kva.example/t53-proj/t53-npm", "https://bücher.example/t53-proj/t53-npm/x/-/x-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/x/-/x-1.0.0.tgz"},
		{"another port", remote, "https://h.example:8443/t53-proj/t53-npm/x/-/x-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/x/-/x-1.0.0.tgz"},
		{"dot-dot out of the prefix", remote, remote + "/../x/-/x-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/../x/-/x-1.0.0.tgz"},
		{"dot-dot inside the prefix", remote, remote + "/a/../b/-/b-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/a/../b/-/b-1.0.0.tgz"},
		{"escaped dot-dot", remote, remote + "/%2e%2e/x/-/x-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/../x/-/x-1.0.0.tgz"},
		{"the prefix itself", remote, remote, rewriteBase + "/t53-proj/t53-npm"},
		{"relative tarball", remote, "/t53-proj/t53-npm/x/-/x-1.0.0.tgz", rewriteBase + "/t53-proj/t53-npm/x/-/x-1.0.0.tgz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := rewrittenTarball(t, tc.tarball, tc.remote)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, rewrittenTarball(t, tc.tarball, ""), got, "same as without remote_url")
		})
	}
}

// A remote_url without a path — registry.npmjs.org — leaves the packument
// byte for byte as RewritePackument makes it, and so does one that does not
// parse.
func TestRewritePackumentForRemote_NoPrefixIsByteIdentical(t *testing.T) {
	in := []byte(`{
		"name": "lodash",
		"dist-tags": {"latest": "4.17.21"},
		"versions": {
			"4.17.21": {"name": "lodash", "dist": {"shasum": "abc", "tarball": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}},
			"4.17.20": {"dist": {"tarball": "https://registry.npmjs.org/@babel/core/-/core-1.0.0.tgz?x=1"}},
			"4.17.19": {"dist": {"tarball": "https://cdn.example/lodash/-/lodash-4.17.19.tgz"}},
			"4.17.18": {"dist": {"tarball": "https://registry.npmjs.org/lodash/../-/lodash-4.17.18.tgz"}}
		}
	}`)
	want := npm.RewritePackument(in, rewriteBase)
	for _, remote := range []string{"", "https://registry.npmjs.org", "https://registry.npmjs.org/", "https://registry.npmjs.org//", "://not a url"} {
		assert.Equal(t, string(want), string(npm.RewritePackumentForRemote(in, rewriteBase, remote)), "remote_url %q", remote)
	}
}

// A query on a tarball under the prefix is dropped, as it always was, and a
// malformed packument is served as it came.
func TestRewritePackumentForRemote_QueryDropped(t *testing.T) {
	const remote = "https://h.example/t53-proj/t53-npm"
	assert.Equal(t, rewriteBase+"/t53-pkg/-/t53-pkg-1.0.0.tgz",
		rewrittenTarball(t, remote+"/t53-pkg/-/t53-pkg-1.0.0.tgz?sig=x", remote))

	in := []byte("not json at all")
	assert.Equal(t, in, npm.RewritePackumentForRemote(in, rewriteBase, remote))
}
