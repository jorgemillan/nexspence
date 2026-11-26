package helm_test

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
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A Helm proxy with remote_auth "gcp" sends the Google access token on the
// index.yaml it fetches itself (fetchHelmIndexDoc), never on a redirect off
// the host, and answers 502 with the fixed message, sending nothing, when the
// token cannot be had.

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

func helmIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-yaml")
	fmt.Fprint(w, "apiVersion: v1\nentries:\n  widget:\n  - name: widget\n    version: 1.0.0\n    created: \"2020-01-01T00:00:00Z\"\n    urls:\n    - charts/widget-1.0.0.tgz\n")
}

func helmCloudGet(t *testing.T, gcp bool, minAgeSecs int, path string) *httptest.ResponseRecorder {
	t.Helper()
	repo := &domain.Repository{
		ID: "t52-helm", Name: "t52-helm", Format: "helm", Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": cloudRemote},
	}
	if gcp {
		repo.ProxyConfig["remote_auth"] = "gcp"
	}
	if minAgeSecs > 0 {
		repo.ProxyConfig["minimum_package_age"] = minAgeSecs
	}
	w := httptest.NewRecorder()
	setup(repo).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/repository/t52-helm"+path, nil))
	return w
}

// CA3: fetchAndRewriteHelmIndex carries the cloud credential for a gcp
// repository and none for a repository without remote_auth.
func TestHelm_Cloud_IndexCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, helmIndex)

	w := helmCloudGet(t, true, 0, "/index.yaml")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = helmCloudGet(t, false, 0, "/index.yaml")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Equal(t, []cloudHit{
		{cloudHost, "/index.yaml", cloudCredential},
		{cloudHost, "/index.yaml", ""},
	}, rec.all())
}

// CA14: a redirect to a subdomain does not take the token along.
func TestHelm_Cloud_RedirectOffHostDropsToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == cloudHost {
			http.Redirect(w, r, "https://sub."+cloudHost+r.URL.Path, http.StatusFound)
			return
		}
		helmIndex(w, r)
	}, "sub."+cloudHost)

	w := helmCloudGet(t, true, 0, "/index.yaml")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []cloudHit{
		{cloudHost, "/index.yaml", cloudCredential},
		{"sub." + cloudHost, "/index.yaml", ""},
	}, rec.all())
}

// CA32: without a token index.yaml is not fetched and the answer is the fixed
// 502. A chart download, whose index lookup swallows the error, still ends
// in the same 502 from the proxy pipeline.
func TestHelm_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, helmIndex)

	requireUpstreamAuthFailed(t, helmCloudGet(t, true, 0, "/index.yaml"))
	requireUpstreamAuthFailed(t, helmCloudGet(t, true, 0, "/charts/widget-1.0.0.tgz"))
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
