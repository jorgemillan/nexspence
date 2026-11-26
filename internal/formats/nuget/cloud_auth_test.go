package nuget_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A NuGet proxy with remote_auth "gcp" sends the Google access token on the
// service index it fetches itself, never on a redirect off the host, and
// answers 502 with the fixed message, sending nothing, when the token cannot
// be had.

const (
	cloudHost   = "gar.t52.test"
	cloudRemote = "https://" + cloudHost
)

var cloudCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

type cloudHit struct{ host, path, auth string }

type cloudHits struct {
	mu   sync.Mutex
	hits []cloudHit
}

func (h *cloudHits) all() []cloudHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]cloudHit(nil), h.hits...)
}

// cloudUpstream serves handler as https://cloudHost (and any extra hosts) on
// port 443 for the rest of the test, records every request it gets and allows
// remote_auth "gcp" for cloudHost.
func cloudUpstream(t *testing.T, handler http.HandlerFunc, hosts ...string) *cloudHits {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{cloudHost}})
	rec := &cloudHits{}
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.hits = append(rec.hits, cloudHit{r.Host, r.URL.Path, r.Header.Get("Authorization")})
		rec.mu.Unlock()
		handler(w, r)
	}), append([]string{cloudHost}, hosts...))
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = client
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return rec
}

func requireUpstreamAuthFailed(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	require.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String())
	require.NotContains(t, w.Body.String(), "t52-detail")
}

const nugetServiceIndex = "/v3/index.json"

func nugetIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"version":"3.0.0","resources":[]}`)
}

func nugetCloudRepoGet(t *testing.T, gcp bool, minAgeSecs int, path string) *httptest.ResponseRecorder {
	t.Helper()
	repo := nugetProxyRepo("t52-nuget", cloudRemote, minAgeSecs)
	if gcp {
		repo.ProxyConfig["remote_auth"] = "gcp"
	}
	return get(setup(repo), "/repository/t52-nuget"+path)
}

// CA3: fetchAndRewriteNuGetIndex carries the cloud credential for a gcp
// repository and none for a repository without remote_auth.
func TestNuGet_Cloud_ServiceIndexCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, nugetIndex)

	w := nugetCloudRepoGet(t, true, 0, "/index.json")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = nugetCloudRepoGet(t, false, 0, "/index.json")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Equal(t, []cloudHit{
		{cloudHost, nugetServiceIndex, cloudCredential},
		{cloudHost, nugetServiceIndex, ""},
	}, rec.all())
}

// CA14: a redirect to a subdomain does not take the token along.
func TestNuGet_Cloud_RedirectOffHostDropsToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == cloudHost {
			http.Redirect(w, r, "https://sub."+cloudHost+r.URL.Path, http.StatusFound)
			return
		}
		nugetIndex(w, r)
	}, "sub."+cloudHost)

	w := nugetCloudRepoGet(t, true, 0, "/index.json")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []cloudHit{
		{cloudHost, nugetServiceIndex, cloudCredential},
		{"sub." + cloudHost, nugetServiceIndex, ""},
	}, rec.all())
}

// CA32: without a token the service index is not fetched and the answer is
// the fixed 502.
func TestNuGet_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, nugetIndex)

	requireUpstreamAuthFailed(t, nugetCloudRepoGet(t, true, 0, "/index.json"))
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
