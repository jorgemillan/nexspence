package oci_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
)

// Two proxies of the same remote_url, each with its own credential, share
// what was learned about the layout (one probe for both) but never a
// credential: each one's probe, manifests, blobs and referrers carry its own
// credential and nothing of the other's, and the web page GAR redirects to
// gets neither.
func TestProxy_PathPrefix_SharedRemoteKeepsCredentialsApart(t *testing.T) {
	basic := func(user, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	}
	type proxy struct{ user, password string }
	team := map[string]proxy{"a": {"team-a", "secret-a"}, "b": {"team-b", "secret-b"}}

	for _, order := range [][]string{{"a", "b"}, {"b", "a"}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			page := newWebPage(t)
			// GAR sends its web page from another host. net/http keeps an
			// Authorization header on a redirect to the same host name on
			// another port, so the page is named by another host name.
			landing := strings.Replace(page.URL, "127.0.0.1", "localhost", 1) + "/landing"
			gar := newRootRegistry(t, &rootRegistry{
				prefix: freshPath("/proj") + "/repo",
				image:  "img",
				bearer: true,
				underPath: func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, landing, http.StatusFound)
				},
			})
			for i, name := range order {
				own := team[name]
				repo := pathProxyRepo(gar.remote())
				repo.ProxyConfig["remote_username"] = own.user
				repo.ProxyConfig[domain.RemotePasswordKey] = own.password
				r, _ := setupWithDeps(repo)
				gar.reset()

				// While the layout is provisional, a miss asks both layouts.
				assert.Equal(t, http.StatusNotFound, registryRequest(r, http.MethodGet, "/v2/other/manifests/1").Code, name)
				for _, target := range []string{layerPath("img"), referrersTarget("img"), "/v2/img/manifests/1", "/v2/img/manifests/" + digest(pathPrefixManifest)} {
					w := registryRequest(r, http.MethodGet, target)
					require.Equal(t, http.StatusOK, w.Code, "%s %s: %s", name, target, w.Body.String())
				}

				seen, auth := gar.requests(), gar.authorizations()
				require.Len(t, auth, len(seen))
				if i == 0 {
					require.Equal(t, "GET "+gar.prefix+"/v2/", seen[0], "the first proxy probes")
					assert.Equal(t, basic(own.user, own.password), auth[0], "%s's probe carries its own credential", name)
				} else {
					assert.NotContains(t, seen, "GET "+gar.prefix+"/v2/", "the second proxy uses what the first learned")
				}
				carried := 0
				for j, a := range auth {
					switch a {
					case "", "Bearer " + rootToken:
					case basic(own.user, own.password):
						carried++
					default:
						t.Errorf("%s: %s carried %q", name, seen[j], a)
					}
				}
				assert.Positive(t, carried, "%s sent its own credential", name)
			}
			require.NotEmpty(t, page.authorizations(), "today's request reached the page")
			for _, a := range page.authorizations() {
				assert.Empty(t, a, "the web page gets no credential")
			}
		})
	}
}
