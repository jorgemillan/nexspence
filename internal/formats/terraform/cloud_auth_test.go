package terraform_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A terraform proxy with remote_auth "gcp" sends the Google access token on
// the registry API calls it relays itself, never on a redirect off the host,
// and answers 502 with the fixed message, sending nothing, when the token
// cannot be had.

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

const tfVersionsPath = "/v1/providers/hashicorp/aws/versions"

func tfVersions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"versions": []any{map[string]any{"version": "5.0.0"}}})
}

func tfGet(t *testing.T, gcp bool, path string) *httptest.ResponseRecorder {
	t.Helper()
	repo := proxyRepo("t52-tf", cloudRemote)
	if gcp {
		repo.ProxyConfig["remote_auth"] = "gcp"
	}
	w := httptest.NewRecorder()
	setup(repo).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/repository/t52-tf"+path, nil))
	return w
}

// CA3: the JSON branch of ServeHTTP carries the cloud credential for a gcp
// repository and none for a repository without remote_auth.
func TestTerraform_Cloud_APICallCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, tfVersions)

	w := tfGet(t, true, tfVersionsPath)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = tfGet(t, false, tfVersionsPath)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Equal(t, []cloudHit{
		{cloudHost, tfVersionsPath, cloudCredential},
		{cloudHost, tfVersionsPath, ""},
	}, rec.all())
}

// CA14: a redirect to a subdomain does not take the token along.
func TestTerraform_Cloud_RedirectOffHostDropsToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == cloudHost {
			http.Redirect(w, r, "https://sub."+cloudHost+r.URL.Path, http.StatusFound)
			return
		}
		tfVersions(w, r)
	}, "sub."+cloudHost)

	w := tfGet(t, true, tfVersionsPath)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []cloudHit{
		{cloudHost, tfVersionsPath, cloudCredential},
		{"sub." + cloudHost, tfVersionsPath, ""},
	}, rec.all())
}

// CA32: without a token the call is not made and the answer is the fixed 502.
func TestTerraform_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, tfVersions)

	requireUpstreamAuthFailed(t, tfGet(t, true, tfVersionsPath))
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
