package cargo_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A Cargo proxy with remote_auth "gcp" sends the Google access token to the
// index host, and to the download host its config.json names only when that
// host is in allowed_hosts (CA33). Everything goes through the shared proxy
// pipeline; these tests pin what the format hands it.

const (
	cloudHost   = "gar.t52.test"
	cloudRemote = "https://" + cloudHost
	cloudDLHost = "static.t52.test"
	foreignHost = "attacker.example"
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
// remote_auth "gcp" for cloudHost and cloudDLHost.
func cloudUpstream(t *testing.T, handler http.HandlerFunc, hosts ...string) *cloudHits {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{cloudHost, cloudDLHost}})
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

const cargoDownload = "/api/v1/crates/serde/1.0.0/download"

// cargoRegistry answers like a sparse registry whose config.json sends
// downloads to dlHost.
func cargoRegistry(dlHost string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == cloudHost && r.URL.Path == "/config.json":
			fmt.Fprintf(w, `{"dl":"https://%s/crates"}`, dlHost)
		case r.Host == cloudHost && r.URL.Path == "/se/rd/serde":
			fmt.Fprintln(w, `{"name":"serde","vers":"1.0.0","deps":[],"cksum":"aa"}`)
		case strings.HasSuffix(r.URL.Path, "/serde/1.0.0/download"):
			_, _ = w.Write([]byte("crate-bytes"))
		default:
			http.NotFound(w, r)
		}
	}
}

func cargoCloudGet(t *testing.T, gcp bool, minAgeSecs int, path string) *httptest.ResponseRecorder {
	t.Helper()
	repo := cargoProxyRepo("t52-cargo", cloudRemote, minAgeSecs)
	if gcp {
		repo.ProxyConfig["remote_auth"] = "gcp"
	}
	return cargoGet(cargoRouter(repo), "/repository/t52-cargo"+path)
}

// CA3: the sparse index carries the cloud credential for a gcp repository
// and none for a repository without remote_auth.
func TestCargo_Cloud_IndexCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, cargoRegistry(cloudDLHost), cloudDLHost)

	w := cargoCloudGet(t, true, 0, "/index/se/rd/serde")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = cargoCloudGet(t, false, 0, "/index/se/rd/serde")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Equal(t, []cloudHit{
		{cloudHost, "/se/rd/serde", cloudCredential},
		{cloudHost, "/se/rd/serde", ""},
	}, rec.all())
}

// CA33: a download on the dl host config.json names gets the credential when
// that host is in allowed_hosts, and none when it is not.
func TestCargo_Cloud_DownloadHostMustBeAllowed(t *testing.T) {
	for _, tc := range []struct {
		dlHost string
		want   string
	}{
		{cloudDLHost, cloudCredential},
		{foreignHost, ""},
	} {
		t.Run(tc.dlHost, func(t *testing.T) {
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
			rec := cloudUpstream(t, cargoRegistry(tc.dlHost), tc.dlHost)

			w := cargoCloudGet(t, true, 0, cargoDownload)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, "crate-bytes", w.Body.String())
			require.Equal(t, []cloudHit{
				{cloudHost, "/config.json", cloudCredential},
				{tc.dlHost, "/crates/serde/1.0.0/download", tc.want},
			}, rec.all())
		})
	}
}

// CA32: without a token nothing is sent — not even config.json, whose
// failure the format swallows — and the download answers the fixed 502.
func TestCargo_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, cargoRegistry(cloudDLHost), cloudDLHost)

	requireUpstreamAuthFailed(t, cargoCloudGet(t, true, 0, cargoDownload))
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
