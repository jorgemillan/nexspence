package repoproxy

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A remote_url can carry its credential as userinfo. The probe sends it to
// remote_url's own host, and a redirect to another host, a subdomain, another
// port or plain http gets none of it: neither the userinfo nor an
// Authorization header — the same boundary tokenRedirectClient keeps for every
// proxy request. The layout is remembered without the userinfo.
func TestOCIPathProbe_URLCredentialsStayOnRemoteHost(t *testing.T) {
	basic := func(user, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	}
	targets := map[string][]string{
		"other host":                {"https://elsewhere.example/landing"},
		"subdomain":                 {"https://sub.registry.example/v2/"},
		"other port":                {"https://registry.example:8443/v2/"},
		"https to http":             {"http://registry.example/PATH/v2/"},
		"back after another host":   {"https://elsewhere.example/landing", "https://registry.example/PATH/v2/"},
		"back after an http hop":    {"http://registry.example/PATH/v2/", "https://registry.example/PATH/v2/"},
		"subdomain then other port": {"https://sub.registry.example/v2/", "https://registry.example:8443/v2/"},
	}
	for _, withUsername := range []bool{false, true} {
		for name, chain := range targets {
			label := name + " (userinfo only)"
			if withUsername {
				label = name + " (userinfo and remote_username)"
			}
			t.Run(label, func(t *testing.T) {
				p := freshOCIPath("userinfo")
				type hop struct {
					url, authorization string
					userinfo           bool
				}
				var mu sync.Mutex
				var hops []hop
				useOCIPathClient(t, &http.Client{CheckRedirect: redirectPolicy, Transport: tokenRedirectTransport(func(req *http.Request) (*http.Response, error) {
					mu.Lock()
					n := len(hops)
					hops = append(hops, hop{url: req.URL.Redacted(), authorization: req.Header.Get("Authorization"), userinfo: req.URL.User != nil})
					mu.Unlock()
					res := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}
					if n < len(chain) {
						res.StatusCode = http.StatusFound
						res.Header.Set("Location", strings.ReplaceAll(chain[n], "/PATH", p))
					}
					return res, nil
				})})

				repo := ociPathRepo("https://url-user:url-secret@registry.example" + p)
				want := basic("url-user", "url-secret")
				if withUsername {
					repo = withOCIPathCredentials(repo)
					want = basic("puller", "probe-secret")
				}
				require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))

				mu.Lock()
				defer mu.Unlock()
				require.Len(t, hops, len(chain)+1)
				assert.Equal(t, want, hops[0].authorization, "remote_url's own host gets the credential")
				for i, h := range hops[1:] {
					assert.Empty(t, h.authorization, "hop %d (%s) gets no Authorization", i+1, h.url)
					assert.False(t, h.userinfo, "hop %d (%s) gets no userinfo", i+1, h.url)
				}

				ociPaths.mu.Lock()
				defer ociPaths.mu.Unlock()
				_, remembered := ociPaths.modes["https://registry.example"+p]
				assert.True(t, remembered, "remembered under scheme, host and path")
				for key := range ociPaths.modes {
					assert.NotContains(t, key, "url-user")
					assert.NotContains(t, key, "url-secret")
				}
			})
		}
	}
}
