package yum_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/formats/yum"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// A yum proxy with remote_auth "gcp" resolves a canonical repodata name
// through the upstream's repomd.xml (FetchUpstreamOnce) before it fetches the
// document. Both requests carry the Google access token. Without a token the
// resolution fails before anything is sent, its error is swallowed like any
// other, and the canonical fetch answers the fixed 502: nothing reaches the
// upstream on either request.

const (
	yumCloudHost   = "gar.t52.test"
	yumCloudRemote = "https://" + yumCloudHost
)

var yumCloudCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

type yumCloudHit struct{ path, auth string }

type yumCloudHits struct {
	mu   sync.Mutex
	hits []yumCloudHit
}

func (h *yumCloudHits) all() []yumCloudHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]yumCloudHit(nil), h.hits...)
}

type yumWebhooks struct {
	mu     sync.Mutex
	events []domain.WebhookPayload
}

func (w *yumWebhooks) Dispatch(p domain.WebhookPayload) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, p)
}

func (w *yumWebhooks) all() []domain.WebhookPayload {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]domain.WebhookPayload(nil), w.events...)
}

// yumCloudUpstream serves a mirror that names its documents by checksum as
// https://gar.t52.test for the rest of the test, records every request and
// allows remote_auth "gcp" for that host.
func yumCloudUpstream(t *testing.T) *yumCloudHits {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{yumCloudHost}})
	primaryGz := gzipBytes(t, upstreamPrimaryXML)
	rec := &yumCloudHits{}
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.hits = append(rec.hits, yumCloudHit{r.URL.Path, r.Header.Get("Authorization")})
		rec.mu.Unlock()
		switch r.URL.Path {
		case "/repodata/repomd.xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, upstreamRepomdXML)
		case "/repodata/11111111-primary.xml.gz":
			w.Header().Set("Content-Type", "application/x-gzip")
			_, _ = w.Write(primaryGz)
		default:
			http.NotFound(w, r)
		}
	}), []string{yumCloudHost})
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = client
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return rec
}

func setupYumCloudProxy(gcp bool, hooks domain.WebhookDispatcher) *gin.Engine {
	pc := map[string]any{"remote_url": yumCloudRemote}
	if gcp {
		pc["remote_auth"] = "gcp"
	}
	repo := &domain.Repository{
		ID: "repo-yum-cloud", Name: "yum-cloud", Format: domain.RepoFormat("yum"),
		Type: domain.TypeProxy, Online: true, ProxyConfig: pc,
	}
	h := yum.New(formats.Deps{
		Repos:      testutil.NewRepoRepo(repo),
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(),
		Assets:     testutil.NewAssetRepo(),
		BlobStore:  testutil.NewBlobStore(),
		BaseURL:    "http://localhost:8080",
		Webhooks:   hooks,
	})
	r := gin.New()
	r.Any("/repository/:repoName/*path", func(c *gin.Context) { h.ServeHTTP(c) })
	return r
}

// CA3: the repomd.xml lookup and the document it names both carry the cloud
// credential for a gcp repository, and nothing for one without remote_auth.
func TestYum_Cloud_CanonicalRepodataCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	for _, tc := range []struct {
		gcp  bool
		auth string
	}{{true, yumCloudCredential}, {false, ""}} {
		rec := yumCloudUpstream(t)
		w := getYum(t, setupYumCloudProxy(tc.gcp, nil), "/repository/yum-cloud/repodata/primary.xml")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, upstreamPrimaryXML, w.Body.String())
		assert.Equal(t, []yumCloudHit{
			{"/repodata/repomd.xml", tc.auth},
			{"/repodata/11111111-primary.xml.gz", tc.auth},
		}, rec.all(), "gcp=%v", tc.gcp)
	}
}

// CA32: without a token neither the repomd.xml lookup nor the canonical fetch
// is sent, and the answer is the fixed 502 in both flavors, with nothing of
// the token source's error in the response or the webhook.
func TestYum_Cloud_CanonicalRepodataTokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := yumCloudUpstream(t)
	hooks := &yumWebhooks{}
	r := setupYumCloudProxy(true, hooks)

	for _, p := range []string{"/repodata/primary.xml", "/repodata/primary.xml.gz"} {
		w := getYum(t, r, "/repository/yum-cloud"+p)
		require.Equal(t, http.StatusBadGateway, w.Code, "%s: %s", p, w.Body.String())
		assert.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String(), p)
	}
	assert.Empty(t, rec.all(), "nothing reaches the upstream")
	events := hooks.all()
	require.NotEmpty(t, events, "the failed fill is reported as proxy.error")
	for _, e := range events {
		raw, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "t52-detail")
		assert.Contains(t, string(raw), "upstream authentication failed")
	}
}
