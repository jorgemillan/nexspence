package oci_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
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
	"github.com/nexspence-oss/nexspence/internal/formats/oci"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/requestctx"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// A proxy with remote_auth "gcp" that cannot authenticate answers every /v2/
// route — manifests, blobs, referrers — with a 502 in the Docker error
// envelope whose message is the fixed one, and tells the proxy.error webhook
// nothing more. The token source's detail never reaches either.

const (
	cloudGARHost   = "europe-west1-docker.pkg.dev"
	cloudGARRemote = "https://" + cloudGARHost
	cloudGARImage  = "t52-proj/t52-docker/img"
	cloudGARBearer = "Bearer t52-bearer-1"
	cloudBlob      = "t52 layer bytes"
)

// cloudEnvelope is the whole body a /v2/ client gets when the proxy could not
// authenticate.
const cloudEnvelope = `{"errors":[{"code":"UNKNOWN","message":"upstream authentication failed"}]}`

const cloudManifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}`

type cloudHop struct {
	path, auth string
}

// cloudGAR answers like Artifact Registry behind a fake transport: /v2/
// routes want a Bearer token, the realm on the same host hands one out for
// Basic oauth2accesstoken:<token>, and realmMode makes the realm refuse or
// fail. Every request is recorded with its Authorization header.
type cloudGAR struct {
	mu        sync.Mutex
	hops      []cloudHop
	realmMode string // "", "401", "403", "503", "cut"
}

func (g *cloudGAR) recorded() []cloudHop {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]cloudHop(nil), g.hops...)
}

func (g *cloudGAR) reply(req *http.Request, status int, hdr http.Header, body string) *http.Response {
	if hdr == nil {
		hdr = http.Header{}
	}
	return &http.Response{
		StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: hdr, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req,
	}
}

func (g *cloudGAR) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != cloudGARHost {
		return nil, fmt.Errorf("cloudGAR: unexpected host %q", req.URL.Host)
	}
	g.mu.Lock()
	g.hops = append(g.hops, cloudHop{path: req.URL.Path, auth: req.Header.Get("Authorization")})
	mode := g.realmMode
	g.mu.Unlock()

	if req.URL.Path == "/v2/token" {
		switch mode {
		case "cut":
			return nil, errors.New("connection reset by peer")
		case "401", "403", "503":
			var code int
			_, _ = fmt.Sscan(mode, &code)
			return g.reply(req, code, nil, `{"errors":[{"code":"DENIED","message":"t52-realm-detail"}]}`), nil
		}
		user, pass, ok := req.BasicAuth()
		if !ok || user != "oauth2accesstoken" || !strings.HasPrefix(pass, "t52-tok-") {
			return g.reply(req, http.StatusUnauthorized, nil, ""), nil
		}
		return g.reply(req, http.StatusOK, nil, `{"token":"t52-bearer-1"}`), nil
	}
	if req.Header.Get("Authorization") != cloudGARBearer {
		challenge := fmt.Sprintf(`Bearer realm="%s/v2/token",service=%q,scope="repository:%s:pull"`,
			cloudGARRemote, cloudGARHost, cloudGARImage)
		return g.reply(req, http.StatusUnauthorized, http.Header{"Www-Authenticate": {challenge}}, ""), nil
	}
	switch {
	case strings.Contains(req.URL.Path, "/manifests/"):
		return g.reply(req, http.StatusOK, http.Header{"Content-Type": {"application/vnd.oci.image.manifest.v1+json"}}, cloudManifest), nil
	case strings.Contains(req.URL.Path, "/blobs/"):
		return g.reply(req, http.StatusOK, http.Header{"Content-Type": {"application/octet-stream"}}, cloudBlob), nil
	case strings.Contains(req.URL.Path, "/referrers/"):
		return g.reply(req, http.StatusOK, http.Header{"Content-Type": {"application/vnd.oci.image.index.v1+json"}},
			`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`), nil
	}
	return g.reply(req, http.StatusNotFound, nil, ""), nil
}

// useCloudGAR routes every upstream request of the test to a fresh cloudGAR
// and turns on the GCP provider for *.pkg.dev.
func useCloudGAR(t *testing.T) *cloudGAR {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	gar := &cloudGAR{}
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{Transport: gar}
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return gar
}

func cloudOCIRepo() *domain.Repository {
	return &domain.Repository{
		ID: "t52-gar", Name: "t52-gar", Format: domain.FormatDocker, Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": cloudGARRemote, "remote_auth": "gcp"},
	}
}

// lockedDispatcher records webhook payloads; the blob fill dispatches from the
// request goroutine, but -race wants the recorder guarded all the same.
type lockedDispatcher struct {
	mu     sync.Mutex
	events []domain.WebhookPayload
}

func (d *lockedDispatcher) Dispatch(p domain.WebhookPayload) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, p)
}

func (d *lockedDispatcher) all() []domain.WebhookPayload {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.WebhookPayload(nil), d.events...)
}

// cloudRoutes are the /v2/ routes a cloud-authenticated OCI proxy fetches
// upstream for.
var cloudRoutes = []struct {
	name, method, path string
}{
	{"manifest by tag", http.MethodGet, "/v2/" + cloudGARImage + "/manifests/1"},
	{"manifest HEAD", http.MethodHead, "/v2/" + cloudGARImage + "/manifests/1"},
	{"manifest by digest", http.MethodGet, "/v2/" + cloudGARImage + "/manifests/" + digest(cloudManifest)},
	{"blob", http.MethodGet, "/v2/" + cloudGARImage + "/blobs/" + digest(cloudBlob)},
	{"blob HEAD", http.MethodHead, "/v2/" + cloudGARImage + "/blobs/" + digest(cloudBlob)},
	{"referrers", http.MethodGet, "/v2/" + cloudGARImage + "/referrers/" + digest(cloudManifest)},
}

func cloudGet(t *testing.T, repo *domain.Repository, disp domain.WebhookDispatcher, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := setupWithWebhooks(repo, disp)
	req := httptest.NewRequest(method, "/repository/"+repo.Name+path, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// assertOpaqueEnvelope checks the answer is the fixed 502 in the Docker
// envelope, and that the webhook said the fixed message and nothing more.
func assertOpaqueEnvelope(t *testing.T, w *httptest.ResponseRecorder, disp *lockedDispatcher, method string) {
	t.Helper()
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	if method != http.MethodHead || w.Body.Len() > 0 {
		assert.JSONEq(t, cloudEnvelope, w.Body.String())
	}
	assert.NotContains(t, w.Body.String(), "t52-detail-")
	assert.NotContains(t, w.Body.String(), "t52-realm-detail")
	events := disp.all()
	require.NotEmpty(t, events, "the failure is reported on the proxy.error webhook")
	for _, e := range events {
		assert.Equal(t, domain.EventProxyError, e.Event)
		assert.Equal(t, repoproxy.UpstreamAuthFailedMessage, e.Asset["error"])
		assert.NotContains(t, fmt.Sprint(e.Asset), "t52-detail-")
		assert.NotContains(t, fmt.Sprint(e.Asset), "t52-tok-")
	}
}

// CA11, CA32: no token — every /v2/ route answers the fixed 502 in the Docker
// envelope and nothing reaches the upstream.
func TestCloudAuth_TokenUnavailable_DockerEnvelope(t *testing.T) {
	for _, rt := range cloudRoutes {
		t.Run(rt.name, func(t *testing.T) {
			gar := useCloudGAR(t)
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
			disp := &lockedDispatcher{}

			w := cloudGet(t, cloudOCIRepo(), disp, rt.method, rt.path)

			assertOpaqueEnvelope(t, w, disp, rt.method)
			assert.Empty(t, gar.recorded(), "no request may reach the upstream without a token")
		})
	}
}

// CA31: the realm refuses or fails — the same 502 envelope, never the
// upstream's 401/403, and no request after the challenge goes without
// Authorization: no anonymous realm retry, no repeat of the request.
func TestCloudAuth_RealmFailure_DockerEnvelope(t *testing.T) {
	for _, mode := range []string{"401", "403", "503", "cut"} {
		for _, rt := range cloudRoutes {
			t.Run(mode+"/"+rt.name, func(t *testing.T) {
				gar := useCloudGAR(t)
				gar.realmMode = mode
				cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
				disp := &lockedDispatcher{}

				w := cloudGet(t, cloudOCIRepo(), disp, rt.method, rt.path)

				assertOpaqueEnvelope(t, w, disp, rt.method)
				hops := gar.recorded()
				require.Len(t, hops, 2, "the challenge probe and one realm request, nothing more: %+v", hops)
				assert.Empty(t, hops[0].auth, "the first request goes before the realm is known")
				assert.Equal(t, "/v2/token", hops[1].path)
				assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1")), hops[1].auth,
					"the realm gets the cloud credential, never an anonymous request")
			})
		}
	}
}

// The mapping is for the sentinel alone: a proxy without remote_auth whose
// upstream is unreachable keeps today's message.
func TestCloudAuth_NonCloudFailureKeepsItsMessage(t *testing.T) {
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("t52-dial-failure")
	})}
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	repo := &domain.Repository{
		ID: "plain", Name: "plain", Format: domain.FormatDocker, Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": "https://registry.example.test"},
	}
	for _, rt := range cloudRoutes {
		if rt.method != http.MethodGet {
			continue
		}
		t.Run(rt.name, func(t *testing.T) {
			w := cloudGet(t, repo, &lockedDispatcher{}, rt.method, rt.path)
			require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "t52-dial-failure")
			assert.NotContains(t, w.Body.String(), repoproxy.UpstreamAuthFailedMessage)
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// CA11, R10: requests for the same blob that wait on one fill get the same
// envelope as the request that owns it.
func TestCloudAuth_BlobWaitersGetTheEnvelope(t *testing.T) {
	gar := useCloudGAR(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true, Hanging: true})
	disp := &lockedDispatcher{}
	r := setupWithWebhooks(cloudOCIRepo(), disp)
	path := "/repository/t52-gar/v2/" + cloudGARImage + "/blobs/" + digest(cloudBlob)

	const n = 4
	results := make(chan *httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			results <- w
		}()
	}
	require.Eventually(t, func() bool { return tokens.Fetches() > 0 }, 5*time.Second, time.Millisecond)
	tokens.Release()
	wg.Wait()
	close(results)

	for w := range results {
		require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		assert.JSONEq(t, cloudEnvelope, w.Body.String())
	}
	assert.Empty(t, gar.recorded())
}

// markedGet answers path for repo and reports whether the request's context
// came out marked as an upstream authentication failure. The mark is read the
// way a group reads it: after the handler returned.
func markedGet(t *testing.T, repo *domain.Repository, method, path string) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	h := oci.New(formats.Deps{
		Repos:      testutil.NewRepoRepo(repo),
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(),
		Assets:     testutil.NewAssetRepo(),
		BlobStore:  testutil.NewBlobStore(),
		BaseURL:    "http://localhost:8080",
		Webhooks:   &lockedDispatcher{},
	})
	marked := false
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(requestctx.WithUser(c.Request.Context(), "test-user-id", "testuser"))
		c.Next()
		marked = c.GetBool(formats.UpstreamAuthFailureKey)
	})
	r.Any("/repository/:repoName/*path", func(c *gin.Context) { h.ServeHTTP(c) })
	req := httptest.NewRequest(method, "/repository/"+repo.Name+path, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w, marked
}

// R20: every opaque 502 a /v2/ route writes — manifests, blobs, referrers —
// carries the mark a group skips the member on; an upstream that refused a
// proxy without remote_auth is not an authentication failure of ours.
func TestCloudAuth_MarksEveryOpaque502(t *testing.T) {
	for _, rt := range cloudRoutes {
		t.Run("gcp without token/"+rt.name, func(t *testing.T) {
			useCloudGAR(t)
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})

			w, marked := markedGet(t, cloudOCIRepo(), rt.method, rt.path)

			require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
			assert.True(t, marked, "the opaque 502 is not marked")
		})
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprintf("basic upstream %d/manifest", status), func(t *testing.T) {
			orig := repoproxy.UpstreamClient
			repoproxy.UpstreamClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
					Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
					Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req,
				}, nil
			})}
			t.Cleanup(func() { repoproxy.UpstreamClient = orig })
			repo := &domain.Repository{
				ID: "plain", Name: "plain", Format: domain.FormatDocker, Type: domain.TypeProxy, Online: true,
				ProxyConfig: map[string]any{"remote_url": "https://registry.example.test",
					"remote_username": "deploy", "remote_password": "s3cret"},
			}

			w, marked := markedGet(t, repo, http.MethodGet, "/v2/"+cloudGARImage+"/manifests/1")

			assert.NotContains(t, w.Body.String(), repoproxy.UpstreamAuthFailedMessage)
			assert.False(t, marked, "an upstream that answered %d is marked as an authentication failure", status)
		})
	}
}
