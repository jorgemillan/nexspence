package npm_test

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// The search route of an npm proxy with remote_auth "gcp" handles its upstream
// errors itself: without a token it answers the fixed 502 body, not its own
// "upstream search failed: …" wrapping.

const (
	searchGARHost   = "europe-west1-npm.pkg.dev"
	searchGARRemote = "https://" + searchGARHost + "/t52-proj/t52-npm"
)

// searchGAR answers the npm search endpoint behind a fake transport and
// records the Authorization header of every request.
type searchGAR struct {
	mu    sync.Mutex
	auths []string
}

func (g *searchGAR) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != searchGARHost {
		return nil, fmt.Errorf("searchGAR: unexpected host %q", req.URL.Host)
	}
	g.mu.Lock()
	g.auths = append(g.auths, req.Header.Get("Authorization"))
	g.mu.Unlock()
	body := `{"objects":[{"package":{"name":"t52-pkg","version":"1.0.0"}}],"total":1,"time":"now"}`
	return &http.Response{
		StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)), Request: req,
	}, nil
}

func (g *searchGAR) recorded() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.auths...)
}

type searchHooks struct {
	mu     sync.Mutex
	events []domain.WebhookPayload
}

func (h *searchHooks) Dispatch(p domain.WebhookPayload) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, p)
}

func (h *searchHooks) all() []domain.WebhookPayload {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]domain.WebhookPayload(nil), h.events...)
}

func cloudSearchRouter(t *testing.T) (*searchGAR, *searchHooks, func(target string) (int, string)) {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	gar := &searchGAR{}
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{Transport: gar}
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })

	repo := testutil.SimpleRepo("t52-npm", "npm")
	repo.Type = domain.TypeProxy
	repo.ProxyConfig = map[string]any{"remote_url": searchGARRemote, "remote_auth": "gcp"}
	hooks := &searchHooks{}
	r := searchRouter(formats.Deps{
		Repos: testutil.NewRepoRepo(repo), Components: testutil.NewComponentRepo(), Assets: testutil.NewAssetRepo(),
		Blobs: testutil.NewBlobStoreRepo(), BlobStore: testutil.NewBlobStore(), Webhooks: hooks,
	})
	return gar, hooks, func(target string) (int, string) {
		w := searchGET(r, target)
		return w.Code, w.Body.String()
	}
}

// CA32: no token — the fixed 502 body, nothing sent upstream, and the token
// source's detail nowhere.
func TestNPMSearch_Cloud_TokenUnavailable_OpaqueBadGateway(t *testing.T) {
	gar, hooks, get := cloudSearchRouter(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})

	code, body := get("/repository/t52-npm/-/v1/search?text=t52")

	require.Equal(t, http.StatusBadGateway, code, body)
	assert.JSONEq(t, `{"error":"upstream authentication failed"}`, body)
	assert.NotContains(t, body, "t52-detail-")
	assert.Empty(t, gar.recorded(), "no request may reach the upstream without a token")
	for _, e := range hooks.all() {
		assert.NotContains(t, fmt.Sprint(e.Asset), "t52-detail-")
	}
}

// With a token the search goes upstream with the cloud credential and the
// answer is relayed as for any proxy.
func TestNPMSearch_Cloud_SendsTheCloudCredential(t *testing.T) {
	gar, _, get := cloudSearchRouter(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})

	code, body := get("/repository/t52-npm/-/v1/search?text=t52")

	require.Equal(t, http.StatusOK, code, body)
	assert.Contains(t, body, "t52-pkg")
	assert.Equal(t, []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))}, gar.recorded())
}
