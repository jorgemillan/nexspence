package npm_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/npm"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// The age-policy lookup of an npm proxy (packumentTimesFor, through
// FetchUpstreamOnce) with remote_auth "gcp": it carries the Google access
// token like the tarball it guards. Without a token its error is swallowed,
// as any lookup error is, nothing is sent, and the tarball answers the fixed
// 502 (PD2).

const (
	npmAgeCloudHost   = "gar.t52.test"
	npmAgeCloudRemote = "https://" + npmAgeCloudHost
)

var npmAgeCloudCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

type npmAgeCloudHit struct{ path, auth string }

type npmAgeCloudHits struct {
	mu   sync.Mutex
	hits []npmAgeCloudHit
}

func (h *npmAgeCloudHits) all() []npmAgeCloudHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]npmAgeCloudHit(nil), h.hits...)
}

// npmAgeCloudUpstream serves a dated packument and its tarball as
// https://gar.t52.test for the rest of the test, records every request and
// allows remote_auth "gcp" for that host.
func npmAgeCloudUpstream(t *testing.T) *npmAgeCloudHits {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{npmAgeCloudHost}})
	rec := &npmAgeCloudHits{}
	published := time.Now().Add(-90 * 24 * time.Hour).UTC().Format(time.RFC3339)
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.hits = append(rec.hits, npmAgeCloudHit{r.URL.Path, r.Header.Get("Authorization")})
		rec.mu.Unlock()
		switch {
		case strings.Contains(r.URL.Path, "/-/"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("tarball-bytes"))
		case r.URL.Path == "/pkg":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "pkg",
				"versions": map[string]any{"1.0.0": map[string]any{"name": "pkg", "version": "1.0.0"}},
				"time":     map[string]any{"1.0.0": published},
			})
		default:
			http.NotFound(w, r)
		}
	}), []string{npmAgeCloudHost})
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = client
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return rec
}

func npmAgedCloudGet(gcp bool) *httptest.ResponseRecorder {
	pc := map[string]any{"remote_url": npmAgeCloudRemote, "minimum_package_age": 7 * 24 * 3600}
	if gcp {
		pc["remote_auth"] = "gcp"
	}
	repo := &domain.Repository{ID: "npm-aged", Name: "npm-aged", Format: "npm", Type: domain.TypeProxy, Online: true, ProxyConfig: pc}
	h := npm.New(formats.Deps{
		Repos:      testutil.NewRepoRepo(repo),
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(),
		Assets:     testutil.NewAssetRepo(),
		BlobStore:  testutil.NewBlobStore(),
		BaseURL:    "http://localhost:8080",
	})
	r := gin.New()
	r.Any("/repository/:repoName/*path", func(c *gin.Context) { h.ServeHTTP(c) })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/repository/npm-aged/pkg/-/pkg-1.0.0.tgz", nil))
	return w
}

// CA3: the publish-time lookup and the tarball both carry the cloud
// credential for a gcp repository, and nothing for one without remote_auth.
func TestNPM_AgePolicy_Cloud_LookupCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	for _, tc := range []struct {
		gcp  bool
		auth string
	}{{true, npmAgeCloudCredential}, {false, ""}} {
		rec := npmAgeCloudUpstream(t)
		w := npmAgedCloudGet(tc.gcp)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "tarball-bytes", w.Body.String())
		assert.Equal(t, []npmAgeCloudHit{
			{"/pkg", tc.auth},
			{"/pkg/-/pkg-1.0.0.tgz", tc.auth},
		}, rec.all(), "gcp=%v", tc.gcp)
	}
}

// CA32: without a token the lookup sends nothing and its failure is
// swallowed; the tarball then answers the fixed 502 and sends nothing either.
func TestNPM_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := npmAgeCloudUpstream(t)

	w := npmAgedCloudGet(true)
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String())
	assert.Empty(t, rec.all(), "nothing reaches the upstream")
}
