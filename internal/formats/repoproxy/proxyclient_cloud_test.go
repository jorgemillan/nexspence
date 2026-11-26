package repoproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
)

// A proxy with proxyConfig.remote_auth "gcp" sends a Google access token as
// Basic "oauth2accesstoken:<token>" under the same destination rules as the
// stored Basic credentials, and refuses to send anything when the repository
// or the server configuration does not allow it.

const (
	cloudHost   = "europe-west1-maven.pkg.dev"
	cloudRemote = "https://" + cloudHost + "/t52-proj/t52-maven"
)

var cloudCredential = basicHeader("oauth2accesstoken", "t52-tok-1")

func enableCloudAuth(t *testing.T) {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
}

func cloudRepo(extra map[string]any) *domain.Repository {
	pc := map[string]any{"remote_url": cloudRemote, "remote_auth": "gcp"}
	for k, v := range extra {
		pc[k] = v
	}
	return &domain.Repository{Name: "t52-gar", Type: domain.TypeProxy, Format: domain.FormatMaven2, ProxyConfig: pc}
}

func observeProxyLog(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { SetLogger(nil) })
	return logs
}

func proxyLogText(logs *observer.ObservedLogs) string {
	var b strings.Builder
	for _, e := range logs.All() {
		b.WriteString(e.Message)
		for k, v := range e.ContextMap() {
			b.WriteString(" " + k + "=")
			if s, ok := v.(string); ok {
				b.WriteString(s)
			} else if raw, err := json.Marshal(v); err == nil {
				b.Write(raw)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestSetUpstreamAuth_Cloud_CredentialFollowsTheHostRules(t *testing.T) {
	enableCloudAuth(t)
	allowedDL := "https://europe-west1-cargo.pkg.dev/t52-proj/dl"
	foreignDL := "https://attacker.example/api/v1/crates"
	tests := []struct {
		name      string
		url       string
		trusted   []string
		preset    string
		want      string
		wantFetch int
	}{
		{"remote_url host", cloudRemote + "/a/b.jar", nil, "", cloudCredential, 1},
		{"explicit default port", "https://" + cloudHost + ":443/t52-proj/t52-maven/a.jar", nil, "", cloudCredential, 1},
		{"host is case-insensitive", "https://EUROPE-west1-maven.pkg.dev/t52-proj/t52-maven/a.jar", nil, "", cloudCredential, 1},
		{"never to another host", "https://attacker.example/a.jar", nil, "", "", 0},
		{"never to another allowed host", "https://us-maven.pkg.dev/a.jar", nil, "", "", 0},
		{"never to a subdomain", "https://sub." + cloudHost + "/a.jar", nil, "", "", 0},
		{"never to another port", "https://" + cloudHost + ":8443/a.jar", nil, "", "", 0},
		{"never on a downgrade", "http://" + cloudHost + "/a.jar", nil, "", "", 0},
		{"existing Authorization wins", cloudRemote + "/a.jar", nil, "Bearer registry-token", "Bearer registry-token", 0},
		{"cargo dl on an allowed host", allowedDL + "/serde/1.0.0/download", []string{allowedDL}, "", cloudCredential, 1},
		{"cargo dl outside allowed_hosts", foreignDL + "/serde/1.0.0/download", []string{foreignDL}, "", "", 0},
		{"cargo dl http on an allowed host", "http://europe-west1-cargo.pkg.dev/t52-proj/dl/serde", []string{"http://europe-west1-cargo.pkg.dev/t52-proj/dl"}, "", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
			ctx := context.Background()
			if len(tt.trusted) > 0 {
				ctx = WithTrustedAuthBases(ctx, tt.trusted...)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tt.preset != "" {
				req.Header.Set("Authorization", tt.preset)
			}
			if err := SetUpstreamAuth(req, cloudRepo(nil)); err != nil {
				t.Fatalf("SetUpstreamAuth: %v", err)
			}
			if got := req.Header.Get("Authorization"); got != tt.want {
				t.Fatalf("Authorization=%q, want %q", got, tt.want)
			}
			if n := len(req.Header.Values("Authorization")); n > 1 {
				t.Fatalf("Authorization set %d times", n)
			}
			if got := tokens.Fetches(); got != tt.wantFetch {
				t.Fatalf("token fetches=%d, want %d", got, tt.wantFetch)
			}
		})
	}
}

// The stored Basic credentials never travel with remote_auth "gcp", even if
// a repository arrived with both (restore, import, SQL).
func TestSetUpstreamAuth_Cloud_IgnoresStoredBasic(t *testing.T) {
	enableCloudAuth(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	req := httptest.NewRequest(http.MethodGet, cloudRemote+"/a.jar", nil)
	repo := cloudRepo(map[string]any{"remote_username": "deploy", "remote_password": "s3cret"})
	if err := SetUpstreamAuth(req, repo); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != cloudCredential {
		t.Fatalf("Authorization=%q, want the cloud credential", got)
	}
}

// R8: a repository whose remote_auth is not exactly "gcp", or a "gcp" one the
// server configuration does not allow, sends nothing: not to remote_url, not
// to another host, not even with an Authorization the caller already set.
func TestSetUpstreamAuth_Cloud_FailsClosed(t *testing.T) {
	enabled := cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}}
	tests := []struct {
		name   string
		policy cloudauth.Policy
		cfg    map[string]any
	}{
		{"upper case", enabled, map[string]any{"remote_auth": "GCP"}},
		{"padded", enabled, map[string]any{"remote_auth": " gcp "}},
		{"unknown provider", enabled, map[string]any{"remote_auth": "aws"}},
		{"foo", enabled, map[string]any{"remote_auth": "foo"}},
		{"null", enabled, map[string]any{"remote_auth": nil}},
		{"false", enabled, map[string]any{"remote_auth": false}},
		{"number", enabled, map[string]any{"remote_auth": 1}},
		{"object", enabled, map[string]any{"remote_auth": map[string]any{}}},
		{"provider disabled", cloudauth.Policy{AllowedHosts: []string{"*.pkg.dev"}}, nil},
		{"host not allowed", enabled, map[string]any{"remote_url": "https://attacker.example/p/r"}},
		{"empty allow list", cloudauth.Policy{Enabled: true, AllowedHosts: []string{}}, nil},
		{"http remote_url", enabled, map[string]any{"remote_url": "http://" + cloudHost + "/p/r"}},
		{"ip remote_url", enabled, map[string]any{"remote_url": "https://169.254.169.254/p/r"}},
		{"userinfo remote_url", enabled, map[string]any{"remote_url": "https://user@" + cloudHost + "/p/r"}},
		{"other port remote_url", enabled, map[string]any{"remote_url": "https://" + cloudHost + ":8443/p/r"}},
		{"null remote_url", enabled, map[string]any{"remote_url": nil}},
		{"remote_url not a string", enabled, map[string]any{"remote_url": 7}},
	}
	targets := []struct {
		name   string
		url    string
		preset string
	}{
		{"remote host", cloudRemote + "/a.jar", ""},
		{"other host", "https://github.com/a.tgz", ""},
		{"preset Authorization", cloudRemote + "/a.jar", "Bearer registry-token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cloudauthtest.Configure(t, tt.policy)
			tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
			logs := observeProxyLog(t)
			for _, target := range targets {
				req := httptest.NewRequest(http.MethodGet, target.url, nil)
				if target.preset != "" {
					req.Header.Set("Authorization", target.preset)
				}
				err := SetUpstreamAuth(req, cloudRepo(tt.cfg))
				if !errors.Is(err, ErrUpstreamAuth) {
					t.Fatalf("%s: err=%v, want ErrUpstreamAuth", target.name, err)
				}
				if got := req.Header.Get("Authorization"); got != target.preset {
					t.Fatalf("%s: Authorization=%q, want %q", target.name, got, target.preset)
				}
			}
			if n := tokens.Fetches(); n != 0 {
				t.Fatalf("token fetched %d times for a repository that may not use it", n)
			}
			if logs.FilterMessageSnippet("refused").Len() == 0 {
				t.Fatalf("no warning in the log: %q", proxyLogText(logs))
			}
			if !strings.Contains(proxyLogText(logs), "t52-gar") {
				t.Fatalf("warning does not name the repository: %q", proxyLogText(logs))
			}
		})
	}
}

// The error is the bare sentinel: the token source's detail goes to the log
// through cloudauth, never into the error a route could print.
func TestSetUpstreamAuth_Cloud_TokenUnavailableIsOpaque(t *testing.T) {
	enableCloudAuth(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	logs := observeProxyLog(t)
	req := httptest.NewRequest(http.MethodGet, cloudRemote+"/a.jar", nil)
	err := SetUpstreamAuth(req, cloudRepo(nil))
	if !errors.Is(err, ErrUpstreamAuth) {
		t.Fatalf("err=%v, want ErrUpstreamAuth", err)
	}
	if err.Error() != "upstream authentication failed" || err.Error() != UpstreamAuthFailedMessage {
		t.Fatalf("err=%q, want the fixed message", err.Error())
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization=%q on a failed token", got)
	}
	if tokens.Fetches() != 1 {
		t.Fatalf("token fetches=%d, want 1", tokens.Fetches())
	}
	text := proxyLogText(logs)
	if !strings.Contains(text, "t52-gar") {
		t.Fatalf("no warning naming the repository: %q", text)
	}
	if strings.Contains(text, "t52-detail-") || strings.Contains(text, "t52-tok-") {
		t.Fatalf("repoproxy log carries the token source's detail or a token: %q", text)
	}
}

// A token that was issued never reaches the log.
func TestSetUpstreamAuth_Cloud_TokenNeverLogged(t *testing.T) {
	enableCloudAuth(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	logs := observeProxyLog(t)
	req := httptest.NewRequest(http.MethodGet, cloudRemote+"/a.jar", nil)
	if err := SetUpstreamAuth(req, cloudRepo(nil)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(proxyLogText(logs), "t52-tok-") {
		t.Fatalf("token in the log: %q", proxyLogText(logs))
	}
}

func TestCloudMode(t *testing.T) {
	tests := []struct {
		name string
		repo *domain.Repository
		want bool
	}{
		{"nil repo", nil, false},
		{"no proxy config", &domain.Repository{}, false},
		{"absent", &domain.Repository{ProxyConfig: map[string]any{"remote_url": cloudRemote}}, false},
		{"empty", &domain.Repository{ProxyConfig: map[string]any{"remote_auth": ""}}, false},
		{"gcp", &domain.Repository{ProxyConfig: map[string]any{"remote_auth": "gcp"}}, true},
		{"invalid counts as cloud", &domain.Repository{ProxyConfig: map[string]any{"remote_auth": "GCP"}}, true},
		{"non-string counts as cloud", &domain.Repository{ProxyConfig: map[string]any{"remote_auth": false}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cloudMode(tt.repo); got != tt.want {
				t.Fatalf("cloudMode=%v, want %v", got, tt.want)
			}
		})
	}
}

func TestRespondUpstreamAuthFailed(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	RespondUpstreamAuthFailed(c)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", w.Code)
	}
	if got := w.Body.String(); got != `{"error":"upstream authentication failed"}` {
		t.Fatalf("body=%q", got)
	}
}

// garHit is one request the fake upstream saw.
type garHit struct {
	host string
	path string
	auth string
}

type garRecorder struct {
	mu   sync.Mutex
	hits []garHit
}

func (g *garRecorder) record(r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hits = append(g.hits, garHit{host: r.Host, path: r.URL.Path, auth: r.Header.Get("Authorization")})
}

func (g *garRecorder) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hits = nil
}

func (g *garRecorder) all() []garHit {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]garHit(nil), g.hits...)
}

// useCloudUpstream serves handler as https://<hosts>:443 and points the shared
// UpstreamClient at it for the rest of the test.
func useCloudUpstream(t *testing.T, handler http.Handler, hosts ...string) {
	t.Helper()
	_, client := cloudauthtest.NewTLSUpstream(t, handler, hosts)
	client.CheckRedirect = redirectPolicy
	orig := UpstreamClient
	UpstreamClient = client
	t.Cleanup(func() { UpstreamClient = orig })
}

func TestDoUpstream_Cloud(t *testing.T) {
	enableCloudAuth(t)
	rec := &garRecorder{}
	useCloudUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch r.URL.Path {
		case "/to-sub":
			http.Redirect(w, r, "https://sub."+cloudHost+"/landed", http.StatusFound)
		case "/to-same":
			http.Redirect(w, r, "https://"+cloudHost+"/landed", http.StatusFound)
		default:
			_, _ = io.WriteString(w, "ok")
		}
	}), cloudHost, "sub."+cloudHost)

	// get answers the status DoUpstream got, or 0 when it sent nothing.
	get := func(t *testing.T, repo *domain.Repository, path string) (int, error) {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+cloudHost+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := DoUpstream(req, repo)
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	basicRepo := &domain.Repository{Name: "t52-basic", Type: domain.TypeProxy, Format: domain.FormatMaven2,
		ProxyConfig: map[string]any{"remote_url": cloudRemote, "remote_username": "deploy", "remote_password": "s3cret"}}

	t.Run("gcp request carries the token", func(t *testing.T) {
		rec.reset()
		cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
		status, err := get(t, cloudRepo(nil), "/t52-proj/t52-maven/a.jar")
		if err != nil || status != http.StatusOK {
			t.Fatalf("status=%d err=%v", status, err)
		}
		want := []garHit{{cloudHost, "/t52-proj/t52-maven/a.jar", cloudCredential}}
		if got := rec.all(); len(got) != 1 || got[0] != want[0] {
			t.Fatalf("hits=%+v, want %+v", got, want)
		}
	})
	t.Run("gcp redirect to a subdomain drops the token", func(t *testing.T) {
		rec.reset()
		cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
		if _, err := get(t, cloudRepo(nil), "/to-sub"); err != nil {
			t.Fatal(err)
		}
		want := []garHit{{cloudHost, "/to-sub", cloudCredential}, {"sub." + cloudHost, "/landed", ""}}
		if got := rec.all(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("hits=%+v, want %+v", got, want)
		}
	})
	t.Run("gcp redirect to the same origin keeps the token", func(t *testing.T) {
		rec.reset()
		cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
		if _, err := get(t, cloudRepo(nil), "/to-same"); err != nil {
			t.Fatal(err)
		}
		want := []garHit{{cloudHost, "/to-same", cloudCredential}, {cloudHost, "/landed", cloudCredential}}
		if got := rec.all(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("hits=%+v, want %+v", got, want)
		}
	})
	t.Run("basic redirect to a subdomain is unchanged", func(t *testing.T) {
		rec.reset()
		if _, err := get(t, basicRepo, "/to-sub"); err != nil {
			t.Fatal(err)
		}
		creds := basicHeader("deploy", "s3cret")
		// net/http forwards Authorization to a subdomain; the Basic flow keeps that.
		want := []garHit{{cloudHost, "/to-sub", creds}, {"sub." + cloudHost, "/landed", creds}}
		if got := rec.all(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("hits=%+v, want %+v", got, want)
		}
	})
	for _, tc := range []struct {
		name   string
		repo   *domain.Repository
		policy *cloudauth.Policy
		fail   bool
	}{
		{"invalid remote_auth sends nothing", cloudRepo(map[string]any{"remote_auth": "GCP"}), nil, false},
		{"disabled provider sends nothing", cloudRepo(nil), &cloudauth.Policy{AllowedHosts: []string{"*.pkg.dev"}}, false},
		{"host outside the list sends nothing", cloudRepo(nil), &cloudauth.Policy{Enabled: true, AllowedHosts: []string{"other.pkg.dev"}}, false},
		{"unavailable token sends nothing", cloudRepo(nil), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec.reset()
			if tc.policy != nil {
				cloudauthtest.Configure(t, *tc.policy)
			}
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: tc.fail})
			status, err := get(t, tc.repo, "/t52-proj/t52-maven/a.jar")
			if !errors.Is(err, ErrUpstreamAuth) || status != 0 {
				t.Fatalf("status=%d err=%v, want ErrUpstreamAuth", status, err)
			}
			if got := rec.all(); len(got) != 0 {
				t.Fatalf("upstream received %+v", got)
			}
		})
	}
}

// CA17: the token comes from the metadata server, which repoproxy's netguard
// would refuse to dial, while a proxy pointed at that same address — or at
// 169.254.169.254 — stays blocked.
func TestSetUpstreamAuth_Cloud_MetadataOutsideNetguard(t *testing.T) {
	enableCloudAuth(t)
	var mu sync.Mutex
	var tokenRequests, otherRequests int
	meta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Metadata-Flavor", "Google")
		if r.URL.Path == "/computeMetadata/v1/instance/service-accounts/default/token" {
			tokenRequests++
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"t52-tok-1","expires_in":3600,"token_type":"Bearer"}`)
			return
		}
		otherRequests++
		_, _ = io.WriteString(w, "metadata")
	}))
	t.Cleanup(meta.Close)
	cloudauth.ResetForTest()
	t.Cleanup(cloudauth.ResetForTest)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(meta.URL, "http://"))

	rec := &garRecorder{}
	useCloudUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, "ok")
	}), cloudHost)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, cloudRemote+"/a.jar", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := DoUpstream(req, cloudRepo(nil))
	if err != nil {
		t.Fatalf("gcp proxy: %v", err)
	}
	_ = resp.Body.Close()
	if got := rec.all(); len(got) != 1 || got[0].auth != cloudCredential {
		t.Fatalf("upstream hits=%+v, want one with the metadata token", got)
	}

	// The guarded client every proxy without its own forward proxy uses.
	UpstreamClient = newUpstreamClient()
	for _, remote := range []string{meta.URL, "http://169.254.169.254"} {
		plain := &domain.Repository{Name: "t52-plain", Type: domain.TypeProxy, Format: domain.FormatRaw,
			ProxyConfig: map[string]any{"remote_url": remote}}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, remote+"/computeMetadata/v1/instance/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := DoUpstream(req, plain)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("%s: a proxy without remote_auth reached the metadata address", remote)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if tokenRequests != 1 || otherRequests != 0 {
		t.Fatalf("metadata token requests=%d other requests=%d, want 1 and 0", tokenRequests, otherRequests)
	}
}
