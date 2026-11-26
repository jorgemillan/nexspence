package gomod_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// CA32, PD2: every age-policy lookup of a gcp Go proxy whose token cannot be
// had answers 502 with exactly the fixed message, not the lookup's error.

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

func agedCloudGet(path string) *httptest.ResponseRecorder {
	repo := goProxyRepo("t52-go", cloudRemote, 7*24*3600)
	repo.ProxyConfig["remote_auth"] = "gcp"
	return get(setup(repo), "/repository/t52-go"+path)
}

// The first lookup of each gate: @latest for serveLatestByAge, the version's
// .info for versionAgeAllowed. Nothing is sent.
func TestGo_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	for _, path := range []string{
		"/example.com/lib/@latest",
		"/example.com/lib/@v/v1.0.0.info",
		"/example.com/lib/@v/v1.0.0.mod",
		"/example.com/lib/@v/v1.0.0.zip",
	} {
		t.Run(path, func(t *testing.T) {
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
			rec := cloudUpstream(t, http.NotFound)

			requireUpstreamAuthFailed(t, agedCloudGet(path))
			require.Empty(t, rec.all(), "nothing reaches the upstream")
		})
	}
}

// The second lookup of each gate, @v/list, when the token stops being
// available after the first one: a young @latest, and an undated .info.
func TestGo_AgePolicy_Cloud_TokenLostBeforeList(t *testing.T) {
	for _, tc := range []struct {
		name, path, first, info string
	}{
		{"latest", "/example.com/lib/@latest", "/example.com/lib/@latest",
			fmt.Sprintf(`{"Version":"v1.1.0","Time":%q}`, ago(time.Hour))},
		{"undated version", "/example.com/lib/@v/v1.0.0.info", "/example.com/lib/@v/v1.0.0.info",
			`{"Version":"v1.0.0"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Short-lived tokens: every lookup asks the source again.
			tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Lifetime: time.Nanosecond})
			rec := cloudUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.first {
					http.NotFound(w, r)
					return
				}
				tokens.SetFailing(true)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.info)
			})

			requireUpstreamAuthFailed(t, agedCloudGet(tc.path))
			require.Equal(t, []string{tc.first}, rec.all(), "@v/list is never asked for")
		})
	}
}

// Any other lookup failure is answered as before, with its own message.
func TestGo_AgePolicy_OtherLookupErrorsUnchanged(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	cloudUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	w := agedCloudGet("/example.com/lib/@latest")
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	require.JSONEq(t, `{"error":"upstream /example.com/lib/@latest: 500 Internal Server Error"}`, w.Body.String())
}
