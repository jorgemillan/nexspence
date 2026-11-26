package rubygems_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// CA32, PD2: the age-policy lookup of a gcp RubyGems proxy whose token cannot
// be had answers 502 with exactly the fixed message, not the lookup's error.

const (
	cloudHost   = "gar.t52.test"
	cloudRemote = "https://" + cloudHost
)

type cloudHits struct {
	mu    sync.Mutex
	paths []string
}

func (h *cloudHits) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.paths...)
}

// cloudUpstream serves handler as https://cloudHost on port 443 for the rest
// of the test, records the path of every request it gets and allows
// remote_auth "gcp" for cloudHost.
func cloudUpstream(t *testing.T, handler http.HandlerFunc) *cloudHits {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{cloudHost}})
	rec := &cloudHits{}
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.paths = append(rec.paths, r.URL.Path)
		rec.mu.Unlock()
		handler(w, r)
	}), []string{cloudHost})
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

// versionAgeAllowed's /info lookup, for a .gem and a quick gemspec.
func TestRubyGems_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	for _, path := range []string{"/gems/rack-3.1.0.gem", "/quick/Marshal.4.8/rack-3.1.0.gemspec.rz"} {
		t.Run(path, func(t *testing.T) {
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
			rec := cloudUpstream(t, http.NotFound)
			repo := gemsProxyRepo("t52-gems", cloudRemote, 7*24*3600)
			repo.ProxyConfig["remote_auth"] = "gcp"
			r, _ := setup(repo)

			requireUpstreamAuthFailed(t, get(r, "/repository/t52-gems"+path))
			require.Empty(t, rec.all(), "nothing reaches the upstream")
		})
	}
}
