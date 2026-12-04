package repoproxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
)

// Every opaque 502 of a proxy that could not authenticate to its upstream
// marks the request's context with UpstreamAuthFailureKey, so a group can tell
// it from a member that answered on its own account: the group asks the next
// member and, when nothing serves, relays the member's own answer (R20). The
// mark is not UpstreamFailureKey — that one carries a status the upstream
// answered, and this upstream was sent nothing.

// served is one request answered by ServeGETWithOptions, with the context it
// ran on.
type served struct {
	w *httptest.ResponseRecorder
	c *gin.Context
}

// memberServe answers path the way a group's member is asked for it.
func memberServe(d formats.Deps, repo *domain.Repository, path string, opts ServeOptions) served {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)
	c.Set(formats.GroupMemberKey, true)
	_ = ServeGETWithOptions(c, d, repo, path, "", base.Coords{Name: "a", Version: "1"}, "application/octet-stream", 0, opts)
	c.Writer.WriteHeaderNow() // as the group does: a bare c.Status reaches the recorder
	return served{w: w, c: c}
}

func TestMarkUpstreamAuthFailure_SetsOnlyTheAuthKey(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())

	MarkUpstreamAuthFailure(c)

	if !c.GetBool(formats.UpstreamAuthFailureKey) {
		t.Fatal("the request is not marked as an upstream authentication failure")
	}
	if v, ok := c.Get(formats.UpstreamFailureKey); ok {
		t.Fatalf("UpstreamFailureKey=%v: the upstream answered nothing", v)
	}
	MarkUpstreamAuthFailure(nil) // a caller without a context is not a panic
}

func TestRespondUpstreamAuthFailed_Marks(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	RespondUpstreamAuthFailed(c)

	if w.Code != http.StatusBadGateway || w.Body.String() != opaqueBody {
		t.Fatalf("status=%d body=%q, want 502 %s", w.Code, w.Body.String(), opaqueBody)
	}
	if !c.GetBool(formats.UpstreamAuthFailureKey) {
		t.Fatal("the opaque 502 is not marked")
	}
	if _, ok := c.Get(formats.UpstreamFailureKey); ok {
		t.Fatal("the opaque 502 claims an upstream status")
	}
}

// The owner of the fill and every request waiting on it answer the opaque
// 502 marked, through the route's own writer, which finds the mark already
// set — a writer of its own cannot leave it out.
func TestServeGET_CloudAuthFailure_MarksOwnerAndWaiters(t *testing.T) {
	enableCloudAuth(t)
	rec := garUpstream(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Hanging: true})
	repo := cloudRepo(nil)
	d, _, hooks := cloudServeDeps(repo)
	lookups := make(chan struct{}, 100)
	d.Assets = observedAssets{d.Assets, lookups}

	const waiters = 3
	markedAtHook := make(chan bool, waiters+1)
	opts := ServeOptions{WriteUpstreamAuthError: func(c *gin.Context) {
		markedAtHook <- c.GetBool(formats.UpstreamAuthFailureKey)
		RespondUpstreamAuthFailed(c)
	}}

	const path = "/a/b/1/b-1.jar"
	results := make(chan served, waiters+1)
	go func() { results <- memberServe(d, repo, path, opts) }()
	// The owner looks the asset up twice, then blocks on the token.
	awaitLookup(t, lookups)
	awaitLookup(t, lookups)
	waitFor(t, func() bool { return tokens.Fetches() == 1 })
	for range waiters {
		go func() { results <- memberServe(d, repo, path, opts) }()
	}
	// Each waiter's lookup is followed at once by joining the owner's fill.
	for range waiters {
		awaitLookup(t, lookups)
	}
	tokens.SetFailing(true)
	tokens.Release()

	for i := range waiters + 1 {
		select {
		case s := <-results:
			if s.w.Code != http.StatusBadGateway || s.w.Body.String() != opaqueBody {
				t.Fatalf("request %d: status=%d body=%q", i, s.w.Code, s.w.Body.String())
			}
			if !s.c.GetBool(formats.UpstreamAuthFailureKey) {
				t.Fatalf("request %d: the opaque 502 is not marked", i)
			}
			if v, ok := s.c.Get(formats.UpstreamFailureKey); ok {
				t.Fatalf("request %d: UpstreamFailureKey=%v on a request the upstream never saw", i, v)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d requests answered", i, waiters+1)
		}
	}
	for range waiters + 1 {
		if !<-markedAtHook {
			t.Fatal("the route's writer ran before the mark was set")
		}
	}
	// One fill: the owner's webhook alone, so every waiter took the owner's
	// outcome rather than a fill of its own.
	assertSanitizedWebhooks(t, hooks, 1)
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("upstream received %+v", got)
	}
}

// I8: an upstream that answered — or could not be reached — is the #848
// failure, kept as the status it answered, and never the authentication mark.
func TestServeGET_BasicUpstreamFailure_IsNotAnAuthFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int // 0: the transport fails
		want   int
	}{
		{"401", http.StatusUnauthorized, http.StatusUnauthorized},
		{"503", http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{"transport", 0, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(srv.Close)
			orig := UpstreamClient
			UpstreamClient = srv.Client()
			if tc.status == 0 {
				UpstreamClient = &http.Client{Transport: inflightTestTransport(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("connection refused")
				})}
			}
			t.Cleanup(func() { UpstreamClient = orig })
			repo := &domain.Repository{Name: "t52-basic", Type: domain.TypeProxy, Format: domain.FormatMaven2,
				ProxyConfig: map[string]any{"remote_url": srv.URL, "remote_username": "deploy", "remote_password": "s3cret"}}
			d, _, _ := cloudServeDeps(repo)

			s := memberServe(d, repo, "/a/b/1/b-1.jar", ServeOptions{})

			if s.w.Code != http.StatusNotFound {
				t.Fatalf("status=%d, want the group's miss", s.w.Code)
			}
			if got, _ := s.c.Get(formats.UpstreamFailureKey); got != tc.want {
				t.Fatalf("UpstreamFailureKey=%v, want %d", got, tc.want)
			}
			if _, ok := s.c.Get(formats.UpstreamAuthFailureKey); ok {
				t.Fatal("an upstream that answered is marked as an authentication failure")
			}
		})
	}
}
