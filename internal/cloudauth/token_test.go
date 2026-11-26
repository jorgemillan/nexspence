package cloudauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/oauth2"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeMetadata is a GCE metadata server double: it issues t52-tok-<n>, records
// the scope asked for and counts every request.
type fakeMetadata struct {
	mu        sync.Mutex
	requests  int
	issued    int
	scopes    []string
	flavor    []string
	expiresIn int
	mode      string // "", "fail500", "fail403", "badjson", "hang"
	release   chan struct{}
}

func newFakeMetadata(t *testing.T) (*fakeMetadata, *httptest.Server) {
	t.Helper()
	m := &fakeMetadata{expiresIn: 3600, release: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(func() {
		m.mu.Lock()
		select {
		case <-m.release:
		default:
			close(m.release)
		}
		m.mu.Unlock()
		srv.Close()
	})
	return m, srv
}

func (m *fakeMetadata) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.requests++
	n := m.requests
	m.scopes = append(m.scopes, r.URL.Query().Get("scopes"))
	m.flavor = append(m.flavor, r.Header.Get("Metadata-Flavor"))
	mode, release, expiresIn := m.mode, m.release, m.expiresIn
	m.mu.Unlock()

	if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" {
		http.NotFound(w, r)
		return
	}
	switch mode {
	case "hang":
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
	case "fail500":
		http.Error(w, fmt.Sprintf("t52-detail-%d", n), http.StatusInternalServerError)
		return
	case "fail403":
		http.Error(w, fmt.Sprintf("t52-detail-%d", n), http.StatusForbidden)
		return
	case "badjson":
		_, _ = w.Write([]byte(`{"access_token": t52-detail-`))
		return
	}
	m.mu.Lock()
	m.issued++
	tok := fmt.Sprintf("t52-tok-%d", m.issued)
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "expires_in": expiresIn, "token_type": "Bearer"})
}

func (m *fakeMetadata) set(mode string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mode = mode
}

func (m *fakeMetadata) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests
}

// isolateADC removes every ADC source from the environment: no credentials
// file, no gcloud file, no metadata host.
func isolateADC(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv(adcFileEnv, "")
	t.Setenv(metadataHostEnv, "")
}

func useMetadata(t *testing.T, srv *httptest.Server) {
	t.Helper()
	isolateADC(t)
	t.Setenv(metadataHostEnv, strings.TrimPrefix(srv.URL, "http://"))
}

// closedURL is an http URL nothing listens on.
func closedURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	return u
}

func newTestProvider(t *testing.T) (*provider, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)}
	p := newProvider(ProviderGCP, ScopeCloudPlatform)
	p.now = clock.Now
	p.probeURL = closedURL(t)
	return p, clock
}

func tokensConcurrently(p *provider, n int) ([]string, []error) {
	toks := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			toks[i], errs[i] = p.token(context.Background())
		}()
	}
	close(start)
	wg.Wait()
	return toks, errs
}

func TestToken_ReusedUntilExpiry_ThenRenewed(t *testing.T) {
	m, srv := newFakeMetadata(t)
	useMetadata(t, srv)
	p, clock := newTestProvider(t)

	toks, errs := tokensConcurrently(p, 50)
	for i := range toks {
		require.NoError(t, errs[i])
		require.Equal(t, "t52-tok-1", toks[i])
	}
	require.Equal(t, 1, m.count(), "one fetch for 50 concurrent callers")

	// Still valid just before the renewal margin.
	clock.Advance(time.Hour - renewMargin - time.Second)
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)
	require.Equal(t, 1, m.count())

	// Past the renewal point: one new fetch for everyone.
	clock.Advance(2 * time.Second)
	toks, errs = tokensConcurrently(p, 50)
	for i := range toks {
		require.NoError(t, errs[i])
		require.Equal(t, "t52-tok-2", toks[i])
	}
	require.Equal(t, 2, m.count())
}

func TestToken_ShortLivedTokenIsStillReused(t *testing.T) {
	m, srv := newFakeMetadata(t)
	m.expiresIn = 2
	useMetadata(t, srv)
	p, clock := newTestProvider(t)

	for range 5 {
		tok, err := p.token(context.Background())
		require.NoError(t, err)
		require.Equal(t, "t52-tok-1", tok)
	}
	require.Equal(t, 1, m.count(), "a 2 s token is not refetched on every call")
	clock.Advance(1500 * time.Millisecond)
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-2", tok)
}

// holdFirstMiss stops the first caller that misses the cache before it joins
// the flight, and lets it go when release is closed. Later callers pass.
func holdFirstMiss(p *provider) (inWindow <-chan struct{}, release chan<- struct{}) {
	in := make(chan struct{})
	rel := make(chan struct{})
	var once sync.Once
	p.afterMiss = func() {
		first := false
		once.Do(func() { first = true })
		if first {
			close(in)
			<-rel
		}
	}
	return in, rel
}

type tokenResult struct {
	tok string
	err error
}

// clockSource issues t52-tok-<n>, valid for an hour on clock, or fails with
// errCountingSource when fail is set.
func clockSource(clock *fakeClock, calls *atomic.Int32, fail bool) fetchFunc {
	return func(context.Context) (*oauth2.Token, error) {
		n := calls.Add(1)
		if fail {
			return nil, errCountingSource
		}
		return &oauth2.Token{AccessToken: fmt.Sprintf("t52-tok-%d", n), Expiry: clock.Now().Add(time.Hour)}, nil
	}
}

// CA4: a caller that saw an empty cache, and joins the flight only after
// another caller's fetch has finished and stored its token, gets that token
// without a second fetch.
func TestToken_FlightEndsBeforeJoin_NoSecondFetch(t *testing.T) {
	p, clock := newTestProvider(t)
	var calls atomic.Int32
	p.override = clockSource(clock, &calls, false)
	inWindow, release := holdFirstMiss(p)

	late := make(chan tokenResult, 1)
	go func() {
		tok, err := p.token(context.Background())
		late <- tokenResult{tok, err}
	}()
	<-inWindow

	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)

	close(release)
	got := <-late
	require.NoError(t, got.err)
	require.Equal(t, "t52-tok-1", got.tok)
	require.Equal(t, int32(1), calls.Load(), "one fetch: the late caller shares the stored token")
}

// The same window when that fetch failed: the late caller is answered from
// the negative cache, without asking the source again.
func TestToken_FlightFailsBeforeJoin_NoSecondFetch(t *testing.T) {
	p, clock := newTestProvider(t)
	var calls atomic.Int32
	p.override = clockSource(clock, &calls, true)
	inWindow, release := holdFirstMiss(p)

	late := make(chan tokenResult, 1)
	go func() {
		tok, err := p.token(context.Background())
		late <- tokenResult{tok, err}
	}()
	<-inWindow

	_, err := p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)

	close(release)
	got := <-late
	require.ErrorIs(t, got.err, ErrUnavailable)
	require.Empty(t, got.tok)
	require.Equal(t, int32(1), calls.Load(), "one fetch: the late caller sees the negative cache")
}

// A caller held in the window across a reset joins with the old generation:
// what the new generation stored is not its answer, and its own fetch never
// reaches the cache.
func TestToken_ResetWhileInWindow_OldFlightDropped(t *testing.T) {
	p, clock := newTestProvider(t)
	var calls atomic.Int32
	p.override = clockSource(clock, &calls, false)
	inWindow, release := holdFirstMiss(p)

	late := make(chan tokenResult, 1)
	go func() {
		tok, err := p.token(context.Background())
		late <- tokenResult{tok, err}
	}()
	<-inWindow

	p.mu.Lock()
	p.resetLocked()
	p.mu.Unlock()
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)

	close(release)
	got := <-late
	require.ErrorIs(t, got.err, ErrUnavailable)
	require.Equal(t, int32(2), calls.Load(), "the old generation fetched on its own")

	tok, err = p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok, "the old generation's token never replaced the cached one")
}

func TestToken_HangingSource_TimesOutWithSingleFlight(t *testing.T) {
	m, srv := newFakeMetadata(t)
	useMetadata(t, srv)
	p, clock := newTestProvider(t)
	p.fetchTimeout = 300 * time.Millisecond
	m.set("hang")

	began := time.Now()
	toks, errs := tokensConcurrently(p, 20)
	elapsed := time.Since(began)
	for i := range toks {
		require.ErrorIs(t, errs[i], ErrUnavailable)
		require.Empty(t, toks[i])
	}
	require.Less(t, elapsed, p.fetchTimeout+2*time.Second)
	require.Equal(t, 1, m.count(), "one fetch in flight for 20 callers")

	// Inside the negative cache: no new fetch, immediate failure.
	_, err := p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
	require.Equal(t, 1, m.count())

	// Metadata fixed and the negative cache expired: the next call works.
	m.set("")
	require.Eventually(t, func() bool {
		// The timed-out fetch may still be unwinding; a caller that joins it
		// is told the token is unavailable, so step past the negative cache
		// on every try.
		clock.Advance(negativeTTL + time.Second)
		tok, err := p.token(context.Background())
		return err == nil && tok == "t52-tok-1"
	}, 5*time.Second, 50*time.Millisecond)
}

// hangingSource ignores cancellation, like an oauth2 TokenSource does.
type hangingSource struct {
	release chan struct{}
	calls   atomic.Int32
}

func (h *hangingSource) Token() (*oauth2.Token, error) {
	n := h.calls.Add(1)
	if n == 1 {
		<-h.release
	}
	return &oauth2.Token{AccessToken: fmt.Sprintf("t52-tok-%d", n), Expiry: time.Now().Add(time.Hour)}, nil
}

func TestToken_LateResultIsDiscarded(t *testing.T) {
	p, clock := newTestProvider(t)
	p.fetchTimeout = 200 * time.Millisecond
	src := &hangingSource{release: make(chan struct{})}
	p.override = tokenSourceFetch(src)

	_, err := p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
	close(src.release)

	var got string
	require.Eventually(t, func() bool {
		// The late fetch may still be finishing; a caller that joins it is
		// told the token is unavailable, so step past the negative cache
		// on every try.
		clock.Advance(negativeTTL + time.Second)
		tok, err := p.token(context.Background())
		got = tok
		return err == nil
	}, 5*time.Second, 20*time.Millisecond)
	require.Equal(t, "t52-tok-2", got, "the token that arrived after the timeout is never served")
}

func TestToken_CallerContextCancelled(t *testing.T) {
	m, srv := newFakeMetadata(t)
	useMetadata(t, srv)
	p, _ := newTestProvider(t)
	m.set("hang")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.token(ctx)
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestToken_NoADC_FailsFast(t *testing.T) {
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Another cloud's metadata service: answers, but not as Google.
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer refusing.Close()
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer hanging.Close()

	for _, tt := range []struct{ name, probe string }{
		{"nothing listens", closedURL(t)},
		{"not a Google metadata server", refusing.URL},
		{"metadata address hangs", hanging.URL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isolateADC(t)
			p := newProvider(ProviderGCP, ScopeCloudPlatform)
			p.probeURL = tt.probe
			began := time.Now()
			_, err := p.token(context.Background())
			require.ErrorIs(t, err, ErrUnavailable)
			require.LessOrEqual(t, time.Since(began), 2*time.Second)
		})
	}
}

func TestProbeMetadata_GoogleFlavor(t *testing.T) {
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
	}))
	defer google.Close()
	p := newProvider(ProviderGCP, ScopeCloudPlatform)
	p.probeURL = google.URL
	require.True(t, p.probeMetadata(context.Background()))
	p.probeURL = "http://%zz"
	require.False(t, p.probeMetadata(context.Background()))
}

func TestToken_NegativeCacheThenRecover(t *testing.T) {
	m, srv := newFakeMetadata(t)
	useMetadata(t, srv)
	p, clock := newTestProvider(t)

	m.set("fail403")
	_, err := p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
	require.Equal(t, 1, m.count())

	m.set("")
	_, err = p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable, "the failure is remembered")
	require.Equal(t, 1, m.count(), "no fetch inside the negative cache")

	clock.Advance(negativeTTL + time.Second)
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)
	require.Equal(t, 2, m.count())
}

// The first resolution can find no ADC at all (GKE metadata not ready yet);
// that verdict is not kept for the life of the process.
func TestToken_NoADCAtFirst_RecoversLater(t *testing.T) {
	_, srv := newFakeMetadata(t)
	isolateADC(t)
	p, clock := newTestProvider(t)

	_, err := p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)

	t.Setenv(metadataHostEnv, strings.TrimPrefix(srv.URL, "http://"))
	clock.Advance(negativeTTL + time.Second)
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)
}

func TestToken_RequestsCloudPlatformScope(t *testing.T) {
	m, srv := newFakeMetadata(t)
	useMetadata(t, srv)
	p, _ := newTestProvider(t)

	_, err := p.token(context.Background())
	require.NoError(t, err)
	m.mu.Lock()
	defer m.mu.Unlock()
	require.Equal(t, []string{"https://www.googleapis.com/auth/cloud-platform"}, m.scopes)
	require.Equal(t, []string{"Google"}, m.flavor)
}

// stsDouble plays the STS behind a forward proxy: it only answers requests
// that arrive in proxy (absolute) form for sts.t52.test.
type stsDouble struct {
	mu       sync.Mutex
	requests []url.Values
	proxied  []string
	auth     []string
}

func (s *stsDouble) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	s.requests = append(s.requests, r.PostForm)
	s.proxied = append(s.proxied, r.URL.Scheme+"://"+r.URL.Host+r.URL.Path)
	s.auth = append(s.auth, r.Header.Get("Proxy-Authorization"))
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Host {
	case "sts.t52.test":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      "t52-tok-sts",
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
			"token_type":        "Bearer",
			"expires_in":        3600,
		})
	case "oauth.t52.test":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "t52-tok-user",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	default:
		http.Error(w, "unexpected host", http.StatusBadGateway)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	b, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

func TestToken_ExternalAccount_STSThroughGlobalProxy(t *testing.T) {
	restorePolicy(t)
	meta, metaSrv := newFakeMetadata(t)
	sts := &stsDouble{}
	proxy := httptest.NewServer(http.HandlerFunc(sts.serve))
	defer proxy.Close()

	isolateADC(t)
	// A metadata server is reachable too: the credentials file must win.
	t.Setenv(metadataHostEnv, strings.TrimPrefix(metaSrv.URL, "http://"))
	dir := t.TempDir()
	subject := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(subject, []byte("t52-oidc-subject"), 0o600))
	credFile := filepath.Join(dir, "external_account.json")
	writeJSON(t, credFile, map[string]any{
		"type":               "external_account",
		"audience":           "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/t52/providers/eks",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
		"token_url":          "http://sts.t52.test/token",
		"credential_source":  map[string]any{"file": subject},
	})
	t.Setenv(adcFileEnv, credFile)
	_, err := Configure(Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}, Proxy: ProxySettings{
		HTTPProxy: proxy.URL, Username: "corp", Password: "proxy-secret",
	}})
	require.NoError(t, err)

	p, _ := newTestProvider(t)
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-sts", tok)

	sts.mu.Lock()
	defer sts.mu.Unlock()
	require.Len(t, sts.requests, 1)
	require.Equal(t, "http://sts.t52.test/token", sts.proxied[0], "the STS request went through the forward proxy")
	require.True(t, strings.HasPrefix(sts.auth[0], "Basic "), "forward proxy credentials are sent")
	require.Equal(t, "t52-oidc-subject", sts.requests[0].Get("subject_token"))
	require.Contains(t, sts.requests[0].Get("scope"), ScopeCloudPlatform)
	require.Equal(t, 0, meta.count(), "no request to the metadata server")
}

func TestToken_GcloudFile_AuthorizedUser(t *testing.T) {
	restorePolicy(t)
	_, metaSrv := newFakeMetadata(t)
	sts := &stsDouble{}
	proxy := httptest.NewServer(http.HandlerFunc(sts.serve))
	defer proxy.Close()

	isolateADC(t)
	t.Setenv(metadataHostEnv, strings.TrimPrefix(metaSrv.URL, "http://"))
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	writeJSON(t, gcloudCredentialsPath(home), map[string]any{
		"type":          "authorized_user",
		"client_id":     "t52-client",
		"client_secret": "t52-client-secret",
		"refresh_token": "t52-refresh",
		"token_uri":     "http://oauth.t52.test/token",
	})
	_, err = Configure(Policy{Enabled: true, Proxy: ProxySettings{HTTPProxy: proxy.URL}})
	require.NoError(t, err)

	p, _ := newTestProvider(t)
	tok, err := p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-user", tok)
	sts.mu.Lock()
	defer sts.mu.Unlock()
	require.Equal(t, []string{"http://oauth.t52.test/token"}, sts.proxied)
}

func TestToken_BadCredentialsFile(t *testing.T) {
	for name, body := range map[string]string{
		"missing file": "",
		"not json":     "t52-detail-file",
		"no type":      `{"client_email":"x"}`,
		"unknown type": `{"type":"t52-unknown"}`,
	} {
		t.Run(name, func(t *testing.T) {
			isolateADC(t)
			path := filepath.Join(t.TempDir(), "adc.json")
			if body != "" {
				require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			}
			t.Setenv(adcFileEnv, path)
			p, _ := newTestProvider(t)
			_, err := p.token(context.Background())
			require.ErrorIs(t, err, ErrUnavailable)
		})
	}
}

func TestToken_NoCallsUntilFirstUse(t *testing.T) {
	restorePolicy(t)
	m, srv := newFakeMetadata(t)
	useMetadata(t, srv)

	_, err := Configure(Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	require.NoError(t, err)
	pol := Current()
	_ = pol.CheckRemoteURL("https://europe-west1-docker.pkg.dev/p/r")
	_ = pol.AllowsRequest(&url.URL{Scheme: "https", Host: "europe-west1-docker.pkg.dev"})
	p, _ := newTestProvider(t)
	require.Equal(t, 0, m.count(), "nothing is resolved before the first token")

	_, err = p.token(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, m.count())
}

func observe(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { SetLogger(nil) })
	return logs
}

func logText(logs *observer.ObservedLogs) string {
	var b strings.Builder
	for _, e := range logs.All() {
		b.WriteString(e.Message)
		for k, v := range e.ContextMap() {
			fmt.Fprintf(&b, " %s=%v", k, v)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestToken_ErrorIsOpaque_DetailOnlyInLog(t *testing.T) {
	for _, tt := range []struct{ mode, inLog string }{
		{"fail500", "t52-detail-"},
		{"badjson", "decode metadata token"},
	} {
		mode := tt.mode
		t.Run(mode, func(t *testing.T) {
			logs := observe(t)
			m, srv := newFakeMetadata(t)
			useMetadata(t, srv)
			p, clock := newTestProvider(t)

			m.set(mode)
			_, err := p.token(context.Background())
			require.ErrorIs(t, err, ErrUnavailable)
			require.Equal(t, ErrUnavailable.Error(), err.Error(), "the error carries no detail")
			require.NotContains(t, err.Error(), "t52-detail-")
			require.NotContains(t, err.Error(), tt.inLog)
			text := logText(logs)
			require.Contains(t, text, tt.inLog, "the detail goes to the log")
			require.Contains(t, text, "provider=gcp")
			require.Equal(t, 1, logs.Len(), "one log line per real fetch")

			// Within the negative cache nothing new is logged.
			_, _ = p.token(context.Background())
			require.Equal(t, 1, logs.Len())

			m.set("")
			clock.Advance(negativeTTL + time.Second)
			tok, err := p.token(context.Background())
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(tok, "t52-tok-"))
			require.NotContains(t, logText(logs), "t52-tok-", "the token never reaches the log")
		})
	}
}

func TestToken_PackageLevel_TestSource(t *testing.T) {
	src := &countingSource{}
	restore := SetTokenSourceForTest(src)
	defer restore()

	tok, err := Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)
	tok, err = Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok, "cached")

	src.fail.Store(true)
	ResetForTest()
	restore2 := SetTokenSourceForTest(src)
	defer restore2()
	_, err = Token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
	require.False(t, errors.Is(err, errCountingSource))
	require.Equal(t, int32(2), src.calls.Load())
}

var errCountingSource = errors.New("t52-detail-source")

type countingSource struct {
	calls atomic.Int32
	fail  atomic.Bool
}

func (c *countingSource) Token() (*oauth2.Token, error) {
	n := c.calls.Add(1)
	if c.fail.Load() {
		return nil, errCountingSource
	}
	return &oauth2.Token{AccessToken: fmt.Sprintf("t52-tok-%d", n), Expiry: time.Now().Add(time.Hour)}, nil
}

func TestToken_EmptyTokenIsAFailure(t *testing.T) {
	p, _ := newTestProvider(t)
	p.override = func(context.Context) (*oauth2.Token, error) { return &oauth2.Token{}, nil }
	_, err := p.token(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
}
