package repoproxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// A cloud-authenticated proxy that cannot authenticate answers an uncached
// request with a 502 whose body is the fixed message — to the owner of the
// fill and to everyone waiting on it — and tells the proxy.error webhook the
// same message and nothing more.

const opaqueBody = `{"error":"upstream authentication failed"}`

type recordedWebhooks struct {
	mu     sync.Mutex
	events []domain.WebhookPayload
}

func (r *recordedWebhooks) Dispatch(p domain.WebhookPayload) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, p)
}

func (r *recordedWebhooks) all() []domain.WebhookPayload {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.WebhookPayload(nil), r.events...)
}

func cloudServeDeps(repo *domain.Repository) (formats.Deps, *testutil.AssetRepo, *recordedWebhooks) {
	assets := testutil.NewAssetRepo()
	hooks := &recordedWebhooks{}
	return formats.Deps{
		Repos:      testutil.NewRepoRepo(repo),
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(),
		Assets:     assets,
		BlobStore:  testutil.NewBlobStore(),
		Webhooks:   hooks,
	}, assets, hooks
}

func cloudServe(d formats.Deps, repo *domain.Repository, path string, maxAge time.Duration, opts ServeOptions) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)
	_ = ServeGETWithOptions(c, d, repo, path, "", base.Coords{Name: "a", Version: "1"}, "application/octet-stream", maxAge, opts)
	return w
}

// garUpstream serves every path with its own name and records each request.
func garUpstream(t *testing.T) *garRecorder {
	t.Helper()
	rec := &garRecorder{}
	useCloudUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		_, _ = io.WriteString(w, "content of "+r.URL.Path)
	}), cloudHost)
	return rec
}

func assertSanitizedWebhooks(t *testing.T, hooks *recordedWebhooks, want int) {
	t.Helper()
	events := hooks.all()
	if len(events) != want {
		t.Fatalf("webhooks=%d, want %d: %+v", len(events), want, events)
	}
	for _, e := range events {
		if e.Event != domain.EventProxyError {
			t.Fatalf("event=%q", e.Event)
		}
		if got := e.Asset["error"]; got != UpstreamAuthFailedMessage {
			t.Fatalf("webhook error=%q, want the fixed message", got)
		}
		if strings.Contains(fmt.Sprint(e.Asset), "t52-detail-") || strings.Contains(fmt.Sprint(e.Asset), "t52-tok-") {
			t.Fatalf("webhook carries the token source's detail: %+v", e.Asset)
		}
	}
}

// CA11, CA32: the shared helper's family — a cache miss with no token.
func TestServeGET_Cloud_TokenUnavailable_OpaqueBadGateway(t *testing.T) {
	enableCloudAuth(t)
	rec := garUpstream(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	repo := cloudRepo(nil)
	d, _, hooks := cloudServeDeps(repo)

	w := cloudServe(d, repo, "/a/b/1/b-1.jar", 0, ServeOptions{})
	if w.Code != http.StatusBadGateway || w.Body.String() != opaqueBody {
		t.Fatalf("status=%d body=%q, want 502 %s", w.Code, w.Body.String(), opaqueBody)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("upstream received %+v", got)
	}
	assertSanitizedWebhooks(t, hooks, 1)
}

// A route family with its own error shape (the Docker envelope on /v2/)
// writes the body through ServeOptions.WriteUpstreamAuthError.
func TestServeGET_Cloud_WriteUpstreamAuthErrorHook(t *testing.T) {
	enableCloudAuth(t)
	garUpstream(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	repo := cloudRepo(nil)
	d, _, _ := cloudServeDeps(repo)
	const envelope = `{"errors":[{"code":"UNKNOWN","message":"upstream authentication failed"}]}`
	opts := ServeOptions{WriteUpstreamAuthError: func(c *gin.Context) {
		c.Data(http.StatusBadGateway, "application/json", []byte(envelope))
	}}
	w := cloudServe(d, repo, "/v2/x/blobs/sha256:00", 0, opts)
	if w.Code != http.StatusBadGateway || w.Body.String() != envelope {
		t.Fatalf("status=%d body=%q, want 502 %s", w.Code, w.Body.String(), envelope)
	}
}

// R10: a request that waits on the fill of the same artifact gets the owner's
// answer, body included, through the same hook.
func TestServeGET_Cloud_WaiterGetsTheOwnersBody(t *testing.T) {
	enableCloudAuth(t)
	rec := garUpstream(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Hanging: true})
	repo := cloudRepo(nil)
	d, _, hooks := cloudServeDeps(repo)
	lookups := make(chan struct{}, 100)
	d.Assets = observedAssets{testutil.NewAssetRepo(), lookups}
	var hookCalls sync.WaitGroup
	hookCalls.Add(2)
	opts := ServeOptions{WriteUpstreamAuthError: func(c *gin.Context) {
		defer hookCalls.Done()
		RespondUpstreamAuthFailed(c)
	}}

	const path = "/a/b/1/b-1.pom"
	owner := make(chan *httptest.ResponseRecorder, 1)
	go func() { owner <- cloudServe(d, repo, path, 0, opts) }()
	// The owner looks the asset up twice, then blocks on the token.
	awaitLookup(t, lookups)
	awaitLookup(t, lookups)
	waitFor(t, func() bool { return tokens.Fetches() == 1 })
	waiter := make(chan *httptest.ResponseRecorder, 1)
	go func() { waiter <- cloudServe(d, repo, path, 0, opts) }()
	// The waiter's lookup is followed at once by joining the owner's fill.
	awaitLookup(t, lookups)
	time.Sleep(20 * time.Millisecond)
	tokens.SetFailing(true)
	tokens.Release()

	for name, ch := range map[string]chan *httptest.ResponseRecorder{"owner": owner, "waiter": waiter} {
		select {
		case w := <-ch:
			if w.Code != http.StatusBadGateway || w.Body.String() != opaqueBody {
				t.Fatalf("%s: status=%d body=%q", name, w.Code, w.Body.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s never answered", name)
		}
	}
	hookCalls.Wait()
	// Only the owner fetched: one webhook, and the waiter took the owner's
	// outcome instead of a fill of its own.
	assertSanitizedWebhooks(t, hooks, 1)
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("upstream received %+v", got)
	}
	if tokens.Fetches() != 1 {
		t.Fatalf("token fetches=%d, want 1", tokens.Fetches())
	}
}

// CA13 (a): 20 requests for the same artifact while the token source hangs
// all answer the opaque 502 with a body once the fetch timeout passes, with a
// single fetch in flight.
func TestServeGET_Cloud_HangingTokenSource_AllAnswerInTime(t *testing.T) {
	enableCloudAuth(t)
	rec := garUpstream(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Hanging: true})
	repo := cloudRepo(nil)
	d, _, hooks := cloudServeDeps(repo)

	const n = 20
	start := time.Now()
	results := make(chan *httptest.ResponseRecorder, n)
	for i := 0; i < n; i++ {
		go func() { results <- cloudServe(d, repo, "/a/b/1/b-1.jar", 0, ServeOptions{}) }()
	}
	for i := 0; i < n; i++ {
		select {
		case w := <-results:
			if w.Code != http.StatusBadGateway || w.Body.String() != opaqueBody {
				t.Fatalf("request %d: status=%d body=%q", i, w.Code, w.Body.String())
			}
		case <-time.After(7*time.Second - time.Since(start)):
			t.Fatalf("only %d of %d requests answered within 7 s", i, n)
		}
	}
	if tokens.Fetches() != 1 {
		t.Fatalf("token fetches=%d, want 1 in flight", tokens.Fetches())
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("upstream received %+v", got)
	}
	for _, e := range hooks.all() {
		if e.Asset["error"] != UpstreamAuthFailedMessage {
			t.Fatalf("webhook error=%q", e.Asset["error"])
		}
	}
}

// CA12, CA32: a cached artifact that needs revalidation is served as a Basic
// proxy with its upstream down serves it, and the webhook says only the fixed
// message.
func TestServeGET_Cloud_RevalidationServesTheCachedCopy(t *testing.T) {
	const path = "/com/example/maven-metadata.xml"
	stale := func(t *testing.T, assets *testutil.AssetRepo, repo string) {
		t.Helper()
		a, err := assets.GetByPath(context.Background(), repo, path)
		if err != nil || a == nil {
			t.Fatalf("cached asset: %v", err)
		}
		a.LastModified = time.Now().Add(-time.Hour)
	}

	// Reference: a Basic proxy whose upstream went away.
	basicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "content of "+r.URL.Path)
	}))
	orig := UpstreamClient
	UpstreamClient = &http.Client{}
	basic := &domain.Repository{Name: "t52-basic", Type: domain.TypeProxy, Format: domain.FormatMaven2,
		ProxyConfig: map[string]any{"remote_url": basicSrv.URL, "remote_username": "deploy", "remote_password": "s3cret"}}
	bd, bassets, _ := cloudServeDeps(basic)
	if w := cloudServe(bd, basic, path, time.Minute, ServeOptions{}); w.Code != http.StatusOK {
		t.Fatalf("basic fill: %d", w.Code)
	}
	basicSrv.Close()
	stale(t, bassets, basic.Name)
	want := cloudServe(bd, basic, path, time.Minute, ServeOptions{})
	UpstreamClient = orig

	enableCloudAuth(t)
	rec := garUpstream(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	repo := cloudRepo(nil)
	d, assets, hooks := cloudServeDeps(repo)
	if w := cloudServe(d, repo, path, time.Minute, ServeOptions{}); w.Code != http.StatusOK {
		t.Fatalf("gcp fill: %d %q", w.Code, w.Body.String())
	}
	stale(t, assets, repo.Name)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	got := cloudServe(d, repo, path, time.Minute, ServeOptions{})

	// Each serves its own cached copy with the same status.
	if want.Code != http.StatusOK || want.Body.String() != "content of "+path {
		t.Fatalf("reference changed: Basic with the upstream down answered %d %q", want.Code, want.Body.String())
	}
	if got.Code != want.Code || got.Body.String() != "content of /t52-proj/t52-maven"+path {
		t.Fatalf("gcp revalidation: %d %q; Basic with the upstream down: %d %q",
			got.Code, got.Body.String(), want.Code, want.Body.String())
	}
	if n := len(rec.all()); n != 1 {
		t.Fatalf("upstream requests=%d, want only the fill", n)
	}
	assertSanitizedWebhooks(t, hooks, 1)
}

// A9: every caller of DispatchProxyError gets the sanitized message, whatever
// wraps the sentinel.
func TestDispatchProxyError_SanitizesUpstreamAuth(t *testing.T) {
	hooks := &recordedWebhooks{}
	d := formats.Deps{Webhooks: hooks}
	DispatchProxyError(d, "t52-gar", "/a.jar", cloudRemote+"/a.jar", ErrUpstreamAuth)
	DispatchProxyError(d, "t52-gar", "/a.jar", cloudRemote+"/a.jar", fmt.Errorf("fetch: %w: t52-detail-9", ErrUpstreamAuth))
	assertSanitizedWebhooks(t, hooks, 2)

	other := &recordedWebhooks{}
	DispatchProxyError(formats.Deps{Webhooks: other}, "r", "/p", "u", fmt.Errorf("connection refused"))
	if got := other.all()[0].Asset["error"]; got != "connection refused" {
		t.Fatalf("other errors changed: %q", got)
	}
}

// R9: no FallbackUpstreamPath in cloud mode — the fallback is another
// request to the upstream with the credential.
func TestServeGET_Cloud_NoFallbackUpstreamPath(t *testing.T) {
	enableCloudAuth(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	rec := &garRecorder{}
	useCloudUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if strings.Contains(r.URL.Path, "/library/") {
			_, _ = io.WriteString(w, "fallback")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}), cloudHost)
	repo := cloudRepo(map[string]any{"remote_url": "https://" + cloudHost})
	repo.Format = domain.FormatDocker
	d, _, _ := cloudServeDeps(repo)
	used := false
	opts := ServeOptions{FallbackUpstreamPath: "/v2/library/nginx/manifests/latest", OnFallbackUsed: func() { used = true }}
	w := cloudServe(d, repo, "/v2/nginx/manifests/latest", 0, opts)
	if w.Code != http.StatusNotFound || used {
		t.Fatalf("status=%d used=%v, want the primary 404 and no fallback", w.Code, used)
	}
	for _, h := range rec.all() {
		if strings.Contains(h.path, "/library/") {
			t.Fatalf("fallback path requested: %+v", rec.all())
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}
