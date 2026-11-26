package huggingface_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/huggingface"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// A Hugging Face proxy with remote_auth "gcp" sends the Google access token
// on the metadata calls (upstreamRequest) and on the HEAD probe
// (upstreamHeadHop) it makes itself, never on a redirect off the host, and
// answers 502 with the fixed message, sending nothing, when the token cannot
// be had. The proxy.error webhook says no more than the client is told.

const (
	cloudHost   = "gar.t52.test"
	cloudRemote = "https://" + cloudHost
)

var cloudCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

type cloudHit struct{ method, host, path, auth string }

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
		rec.hits = append(rec.hits, cloudHit{r.Method, r.Host, r.URL.Path, r.Header.Get("Authorization")})
		rec.mu.Unlock()
		handler(w, r)
	}), append([]string{cloudHost}, hosts...))
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = client
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return rec
}

type cloudWebhooks struct {
	mu     sync.Mutex
	events []domain.WebhookPayload
}

func (w *cloudWebhooks) Dispatch(p domain.WebhookPayload) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, p)
}

func (w *cloudWebhooks) all() []domain.WebhookPayload {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]domain.WebhookPayload(nil), w.events...)
}

const (
	hfAPIPath     = "/api/models/bert-base-uncased"
	hfResolvePath = "/bert-base-uncased/resolve/main/config.json"
)

func hfUpstream(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case hfAPIPath:
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"bert-base-uncased"}`)
	case hfResolvePath:
		w.Header().Set("ETag", `"upstream-etag"`)
		w.Header().Set("X-Repo-Commit", upstreamCommit)
	default:
		http.NotFound(w, r)
	}
}

func hfCloudDo(t *testing.T, gcp bool, method, path string) (*httptest.ResponseRecorder, *cloudWebhooks) {
	t.Helper()
	repo := testutil.SimpleRepo("t52-hf", "huggingface")
	repo.Type = domain.TypeProxy
	repo.ProxyConfig = map[string]any{"remote_url": cloudRemote}
	if gcp {
		repo.ProxyConfig["remote_auth"] = "gcp"
	}
	hooks := &cloudWebhooks{}
	h := huggingface.New(formats.Deps{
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
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, "/repository/t52-hf"+path, nil))
	return w, hooks
}

// CA3: upstreamRequest and upstreamHeadHop carry the cloud credential for a
// gcp repository and none for a repository without remote_auth.
func TestHuggingFace_Cloud_UpstreamCallsCarryToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, hfUpstream)

	for _, gcp := range []bool{true, false} {
		w, _ := hfCloudDo(t, gcp, http.MethodGet, hfAPIPath)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		w, _ = hfCloudDo(t, gcp, http.MethodHead, hfResolvePath)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}

	require.Equal(t, []cloudHit{
		{http.MethodGet, cloudHost, hfAPIPath, cloudCredential},
		{http.MethodHead, cloudHost, hfResolvePath, cloudCredential},
		{http.MethodGet, cloudHost, hfAPIPath, ""},
		{http.MethodHead, cloudHost, hfResolvePath, ""},
	}, rec.all())
}

// CA14: a metadata call redirected to a subdomain does not take the token
// along; the HEAD probe stops at a redirect off the host, as it always has.
func TestHuggingFace_Cloud_RedirectOffHostDropsToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := cloudUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == cloudHost {
			http.Redirect(w, r, "https://sub."+cloudHost+r.URL.Path, http.StatusFound)
			return
		}
		hfUpstream(w, r)
	}, "sub."+cloudHost)

	w, _ := hfCloudDo(t, true, http.MethodGet, hfAPIPath)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w, _ = hfCloudDo(t, true, http.MethodHead, hfResolvePath)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []cloudHit{
		{http.MethodGet, cloudHost, hfAPIPath, cloudCredential},
		{http.MethodGet, "sub." + cloudHost, hfAPIPath, ""},
		{http.MethodHead, cloudHost, hfResolvePath, cloudCredential},
	}, rec.all())
}

// CA32: without a token neither call is made; the client gets the fixed 502
// and the webhook the fixed message.
func TestHuggingFace_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, hfUpstream)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		path := hfAPIPath
		if method == http.MethodHead {
			path = hfResolvePath
		}
		w, hooks := hfCloudDo(t, true, method, path)
		require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		require.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String())
		events := hooks.all()
		require.Len(t, events, 1, method)
		require.Equal(t, domain.EventProxyError, events[0].Event)
		require.Equal(t, repoproxy.UpstreamAuthFailedMessage, events[0].Asset["error"])
		require.NotContains(t, fmt.Sprint(events[0].Asset), "t52-detail")
	}
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
