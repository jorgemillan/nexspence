package pypi_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// The age-policy lookup of a PyPI proxy (fetchSimpleUploadTimes, through
// FetchUpstreamOnce) with remote_auth "gcp": it carries the Google access
// token like the download it guards. Without a token its error is swallowed,
// as any lookup error is, nothing is sent, and the download answers the fixed
// 502 (PD2).

const (
	pypiCloudHost   = "gar.t52.test"
	pypiCloudRemote = "https://" + pypiCloudHost
)

var pypiCloudCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

type pypiCloudHit struct{ path, auth string }

type pypiCloudHits struct {
	mu   sync.Mutex
	hits []pypiCloudHit
}

func (h *pypiCloudHits) all() []pypiCloudHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]pypiCloudHit(nil), h.hits...)
}

// pypiCloudUpstream serves a PEP 691-capable index as https://gar.t52.test
// for the rest of the test, records every request and allows remote_auth
// "gcp" for that host.
func pypiCloudUpstream(t *testing.T) *pypiCloudHits {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{pypiCloudHost}})
	rec := &pypiCloudHits{}
	uploaded := time.Now().Add(-90 * 24 * time.Hour).UTC().Format(time.RFC3339)
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.hits = append(rec.hits, pypiCloudHit{r.URL.Path, r.Header.Get("Authorization")})
		rec.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/packages/"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("wheel-bytes"))
		case strings.TrimSuffix(r.URL.Path, "/") == "/simple/requests":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			fmt.Fprintf(w, `{"name":"requests","files":[{"filename":%q,"url":"%s/packages/ab/cd/%s","upload-time":%q}]}`,
				oldWhl, pypiCloudRemote, oldWhl, uploaded)
		default:
			http.NotFound(w, r)
		}
	}), []string{pypiCloudHost})
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = client
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return rec
}

func pypiAgedCloudGet(t *testing.T, gcp bool) *httptest.ResponseRecorder {
	t.Helper()
	repo := proxyRepo("pypi-aged", pypiCloudRemote)
	repo.ProxyConfig["minimum_package_age"] = 7 * 24 * 3600
	if gcp {
		repo.ProxyConfig["remote_auth"] = "gcp"
	}
	w := httptest.NewRecorder()
	setupExtra(repo).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/repository/pypi-aged/packages/ab/cd/"+oldWhl, nil))
	return w
}

// CA3: the upload-time lookup and the download both carry the cloud
// credential for a gcp repository, and nothing for one without remote_auth.
func TestPyPI_AgePolicy_Cloud_LookupCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	for _, tc := range []struct {
		gcp  bool
		auth string
	}{{true, pypiCloudCredential}, {false, ""}} {
		rec := pypiCloudUpstream(t)
		w := pypiAgedCloudGet(t, tc.gcp)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "wheel-bytes", w.Body.String())
		assert.Equal(t, []pypiCloudHit{
			{"/simple/requests", tc.auth},
			{"/packages/ab/cd/" + oldWhl, tc.auth},
		}, rec.all(), "gcp=%v", tc.gcp)
	}
}

// CA32: without a token the lookup sends nothing and its failure is
// swallowed; the download then answers the fixed 502 and sends nothing
// either.
func TestPyPI_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := pypiCloudUpstream(t)

	w := pypiAgedCloudGet(t, true)
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String())
	assert.Empty(t, rec.all(), "nothing reaches the upstream")
}
