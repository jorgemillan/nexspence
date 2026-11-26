package repoproxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
)

// The OCI token flow of a proxy with remote_auth "gcp": the cloud credential
// goes to the token realm only, every request of the flow follows redirects
// under the strict policy, and a flow that cannot end in a Bearer request is
// a 502 — never an anonymous retry or a repeat without Authorization.

const (
	garHost     = "europe-west1-docker.pkg.dev"
	garRemote   = "https://" + garHost
	garManifest = "/v2/t52-proj/t52-docker/img/manifests/1"
	garBearer   = "Bearer t52-bearer-1"
)

// cloudRegistry answers like Artifact Registry: manifests need a Bearer
// token, the realm hands one out, Basic formats need the Basic credential.
// It can redirect one kind of request ("first", "token", "bearer") to
// redirectTo, and send the landing hop back to the origin once more.
type cloudRegistry struct {
	mu         sync.Mutex
	hops       []ociHop
	realm      string
	noScope    bool
	realmMode  string // "", "401", "403", "503", "cut"
	redirectOn string
	redirectTo string
	back       bool
}

func (f *cloudRegistry) recorded() []ociHop {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ociHop(nil), f.hops...)
}

// landings are the hops a redirect led to.
func (f *cloudRegistry) landings() []ociHop {
	var out []ociHop
	for _, h := range f.recorded() {
		if strings.HasPrefix(h.path, "/_r/") {
			out = append(out, h)
		}
	}
	return out
}

func (f *cloudRegistry) redirect(req *http.Request, kind string) *http.Response {
	if f.redirectOn != kind || strings.HasPrefix(req.URL.Path, "/_r/") {
		return nil
	}
	loc := f.redirectTo + "/_r" + req.URL.Path
	if req.URL.RawQuery != "" {
		loc += "?" + req.URL.RawQuery
	}
	return f.reply(req, http.StatusFound, map[string]string{"Location": loc}, "")
}

func (f *cloudRegistry) reply(req *http.Request, status int, hdr map[string]string, body string) *http.Response {
	res := &http.Response{StatusCode: status, Header: make(http.Header), Request: req, Body: io.NopCloser(strings.NewReader(body))}
	for k, v := range hdr {
		res.Header.Set(k, v)
	}
	return res
}

func (f *cloudRegistry) roundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.hops = append(f.hops, ociHop{host: req.URL.Host, path: req.URL.Path, auth: req.Header.Get("Authorization")})
	f.mu.Unlock()

	path := req.URL.Path
	if rest, ok := strings.CutPrefix(path, "/_r/b/"); ok {
		path = "/" + rest
	} else if rest, ok := strings.CutPrefix(path, "/_r/"); ok {
		if f.back {
			// Second hop: back to the origin, where the credential must not reappear.
			return f.reply(req, http.StatusFound, map[string]string{"Location": garRemote + "/_r/b/" + rest}, ""), nil
		}
		path = "/" + rest
	}
	landed := path != req.URL.Path
	switch {
	case strings.HasSuffix(path, "/token"):
		switch f.realmMode {
		case "cut":
			return nil, errors.New("connection reset by peer")
		case "401", "403", "503":
			var code int
			_, _ = fmt.Sscan(f.realmMode, &code)
			return f.reply(req, code, nil, `{"errors":[{"code":"DENIED"}]}`), nil
		}
		if r := f.redirect(req, "token"); r != nil {
			return r, nil
		}
		return f.reply(req, http.StatusOK, nil, `{"token":"t52-bearer-1"}`), nil
	case strings.HasSuffix(path, ".jar"):
		if r := f.redirect(req, "first"); r != nil && req.Header.Get("Authorization") != "" {
			return r, nil
		}
		if landed || req.Header.Get("Authorization") != "" {
			return f.reply(req, http.StatusOK, nil, "jar"), nil
		}
		return f.reply(req, http.StatusUnauthorized, map[string]string{"WWW-Authenticate": `Basic realm="t52"`}, ""), nil
	case landed || req.Header.Get("Authorization") == garBearer:
		if r := f.redirect(req, "bearer"); r != nil {
			return r, nil
		}
		return f.reply(req, http.StatusOK, nil, "manifest"), nil
	}
	challenge := fmt.Sprintf(`Bearer realm=%q,service=%q`, f.realm, garHost)
	if !f.noScope {
		challenge += `,scope="repository:t52-proj/t52-docker/img:pull"`
	}
	return f.reply(req, http.StatusUnauthorized, map[string]string{"WWW-Authenticate": challenge}, ""), nil
}

func (f *cloudRegistry) client() *http.Client {
	return &http.Client{Transport: tokenRedirectTransport(f.roundTrip), CheckRedirect: redirectPolicy}
}

func garRepo(format domain.RepoFormat, extra map[string]any) *domain.Repository {
	pc := map[string]any{"remote_url": garRemote, "remote_auth": "gcp"}
	for k, v := range extra {
		pc[k] = v
	}
	return &domain.Repository{Name: "t52-gar", Type: domain.TypeProxy, Format: format, ProxyConfig: pc}
}

func fetchFromGAR(t *testing.T, reg *cloudRegistry, repo *domain.Repository, path string) (int, error) {
	t.Helper()
	resp, err := fetchUpstreamWithDockerHubAuth(context.Background(), repo, reg.client(), http.MethodGet, garRemote+path, garRemote, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func assertHops(t *testing.T, got, want []ociHop) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("hops=%+v\nwant %+v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("hop %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// CA1, CA3, R3: the realm on the registry's host gets the cloud credential,
// the manifest only the Bearer — the first request carries nothing.
func TestFetchUpstreamWithDockerHubAuth_Cloud_CredentialOnlyAtTheRealm(t *testing.T) {
	enableCloudAuth(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	for _, format := range []domain.RepoFormat{domain.FormatDocker, domain.FormatOCI} {
		t.Run(string(format), func(t *testing.T) {
			reg := &cloudRegistry{realm: garRemote + "/v2/token"}
			status, err := fetchFromGAR(t, reg, garRepo(format, nil), garManifest)
			if err != nil || status != http.StatusOK {
				t.Fatalf("status=%d err=%v", status, err)
			}
			assertHops(t, reg.recorded(), []ociHop{
				{garHost, garManifest, ""},
				{garHost, "/v2/token", cloudCredential},
				{garHost, garManifest, garBearer},
			})
		})
	}
}

// R3, PD3: a realm on another host is asked without the credential.
func TestFetchUpstreamWithDockerHubAuth_Cloud_ForeignRealmAskedAnonymously(t *testing.T) {
	enableCloudAuth(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	reg := &cloudRegistry{realm: "https://auth.example/v2/token"}
	status, err := fetchFromGAR(t, reg, garRepo(domain.FormatDocker, nil), garManifest)
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	assertHops(t, reg.recorded(), []ociHop{
		{garHost, garManifest, ""},
		{"auth.example", "/v2/token", ""},
		{garHost, garManifest, garBearer},
	})
	// The first request still checked that the token can be had.
	if tokens.Fetches() != 1 {
		t.Fatalf("token fetches=%d, want 1", tokens.Fetches())
	}
}

// A Basic-direct format through the shared helper carries the credential on
// the request itself, and a 401 from the upstream is returned as today.
func TestFetchUpstreamWithDockerHubAuth_Cloud_BasicDirectFormat(t *testing.T) {
	enableCloudAuth(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	const jar = "/t52-proj/t52-maven/a/b/1/b-1.jar"
	reg := &cloudRegistry{realm: garRemote + "/v2/token"}
	status, err := fetchFromGAR(t, reg, garRepo(domain.FormatMaven2, nil), jar)
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	assertHops(t, reg.recorded(), []ociHop{{garHost, jar, cloudCredential}})

	// An OCI challenge on a Maven path is not followed, with or without the
	// cloud mode: the 401 is the upstream's answer.
	reg = &cloudRegistry{realm: garRemote + "/v2/token"}
	status, err = fetchFromGAR(t, reg, garRepo(domain.FormatMaven2, nil), "/v2/x/manifests/1")
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("status=%d err=%v, want the upstream's 401", status, err)
	}
	assertHops(t, reg.recorded(), []ociHop{{garHost, "/v2/x/manifests/1", cloudCredential}})
}

// CA31, PD3: when the realm refuses, fails or cannot be asked, the answer is
// ErrUpstreamAuth with no anonymous token request and no request without
// Authorization after the challenge.
func TestFetchUpstreamWithDockerHubAuth_Cloud_RealmFailureIsUpstreamAuth(t *testing.T) {
	tests := []struct {
		name  string
		reg   *cloudRegistry
		path  string
		hops  []ociHop
		warns string
	}{
		{"realm 401", &cloudRegistry{realm: garRemote + "/v2/token", realmMode: "401"}, garManifest,
			[]ociHop{{garHost, garManifest, ""}, {garHost, "/v2/token", cloudCredential}}, "401"},
		{"realm 403", &cloudRegistry{realm: garRemote + "/v2/token", realmMode: "403"}, garManifest,
			[]ociHop{{garHost, garManifest, ""}, {garHost, "/v2/token", cloudCredential}}, "403"},
		{"realm 503", &cloudRegistry{realm: garRemote + "/v2/token", realmMode: "503"}, garManifest,
			[]ociHop{{garHost, garManifest, ""}, {garHost, "/v2/token", cloudCredential}}, "503"},
		{"realm cuts the connection", &cloudRegistry{realm: garRemote + "/v2/token", realmMode: "cut"}, garManifest,
			[]ociHop{{garHost, garManifest, ""}, {garHost, "/v2/token", cloudCredential}}, "connection reset"},
		{"foreign realm 401", &cloudRegistry{realm: "https://auth.example/v2/token", realmMode: "401"}, garManifest,
			[]ociHop{{garHost, garManifest, ""}, {"auth.example", "/v2/token", ""}}, "401"},
		{"challenge without a scope", &cloudRegistry{realm: garRemote + "/v2/token", noScope: true}, "/v2/_catalog",
			[]ociHop{{garHost, "/v2/_catalog", ""}}, "scope"},
		{"http realm under https", &cloudRegistry{realm: "http://" + garHost + "/v2/token"}, garManifest,
			[]ociHop{{garHost, garManifest, ""}}, "realm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enableCloudAuth(t)
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
			logs := observeProxyLog(t)
			status, err := fetchFromGAR(t, tt.reg, garRepo(domain.FormatDocker, nil), tt.path)
			if !errors.Is(err, ErrUpstreamAuth) {
				t.Fatalf("status=%d err=%v, want ErrUpstreamAuth", status, err)
			}
			if err.Error() != UpstreamAuthFailedMessage {
				t.Fatalf("err=%q is not the bare sentinel", err.Error())
			}
			assertHops(t, tt.reg.recorded(), tt.hops)
			text := proxyLogText(logs)
			if !strings.Contains(text, "t52-gar") || !strings.Contains(text, tt.warns) {
				t.Fatalf("log does not say why (%q): %q", tt.warns, text)
			}
			if strings.Contains(text, "retrying anonymously") {
				t.Fatalf("log promises an anonymous retry: %q", text)
			}
			if strings.Contains(text, "t52-tok-") || strings.Contains(text, "t52-bearer-") {
				t.Fatalf("token in the log: %q", text)
			}
		})
	}
}

// CA10, CA11: nothing reaches the registry when the repository may not use
// the credential or the token cannot be had.
func TestFetchUpstreamWithDockerHubAuth_Cloud_NothingSentWithoutAToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		repo    *domain.Repository
		failing bool
	}{
		{"token unavailable", garRepo(domain.FormatDocker, nil), true},
		{"invalid remote_auth", garRepo(domain.FormatDocker, map[string]any{"remote_auth": "GCP"}), false},
		{"host not allowed", garRepo(domain.FormatDocker, map[string]any{"remote_url": "https://attacker.example"}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enableCloudAuth(t)
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: tc.failing})
			reg := &cloudRegistry{realm: garRemote + "/v2/token"}
			_, err := fetchFromGAR(t, reg, tc.repo, garManifest)
			if !errors.Is(err, ErrUpstreamAuth) {
				t.Fatalf("err=%v, want ErrUpstreamAuth", err)
			}
			if got := reg.recorded(); len(got) != 0 {
				t.Fatalf("registry received %+v", got)
			}
		})
	}
}

// CA14: a redirect on any request of the cloud flow keeps Authorization only
// on the same origin and never restores it later in the chain. The Basic flow
// keeps today's behavior: net/http's rules on the request and the Bearer
// retry, the strict policy on the realm.
func TestFetchUpstreamWithDockerHubAuth_Cloud_RedirectPolicy(t *testing.T) {
	targets := []struct {
		name string
		to   string
		same bool
	}{
		{"other host", "https://other.pkg.dev", false},
		{"subdomain", "https://sub." + garHost, false},
		{"other port", "https://" + garHost + ":8443", false},
		{"http", "http://" + garHost, false},
		{"same origin", garRemote, true},
	}
	basic := map[string]any{"remote_auth": "", "remote_username": "puller", "remote_password": "s3cret"}
	creds := basicHeader("puller", "s3cret")
	kinds := []struct {
		on     string
		format domain.RepoFormat
		path   string
		cloud  string // Authorization on the redirected request, cloud mode
	}{
		{"first", domain.FormatMaven2, "/t52-proj/t52-maven/a.jar", cloudCredential},
		{"token", domain.FormatDocker, garManifest, cloudCredential},
		{"bearer", domain.FormatDocker, garManifest, garBearer},
	}
	for _, kind := range kinds {
		for _, target := range targets {
			for _, back := range []bool{false, true} {
				if back && target.same {
					continue
				}
				name := kind.on + "/" + target.name
				if back {
					name += "/then back to the origin"
				}
				t.Run("gcp/"+name, func(t *testing.T) {
					enableCloudAuth(t)
					cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
					reg := &cloudRegistry{realm: garRemote + "/v2/token", redirectOn: kind.on, redirectTo: target.to, back: back}
					status, err := fetchFromGAR(t, reg, garRepo(kind.format, nil), kind.path)
					if err != nil || status != http.StatusOK {
						t.Fatalf("status=%d err=%v hops=%+v", status, err, reg.recorded())
					}
					want := ""
					if target.same {
						want = kind.cloud
					}
					landings := reg.landings()
					if len(landings) == 0 {
						t.Fatalf("no redirect followed: %+v", reg.recorded())
					}
					for _, h := range landings {
						if h.auth != want {
							t.Errorf("landing %+v: Authorization=%q, want %q", h, h.auth, want)
						}
					}
				})
			}
		}
	}

	// Basic: what the base sends, single hop.
	basicWant := map[string]map[string]string{
		"first":  {"other host": "", "subdomain": creds, "other port": creds, "http": creds, "same origin": creds},
		"token":  {"other host": "", "subdomain": "", "other port": "", "http": "", "same origin": creds},
		"bearer": {"other host": "", "subdomain": garBearer, "other port": garBearer, "http": garBearer, "same origin": garBearer},
	}
	for _, kind := range kinds {
		for _, target := range targets {
			t.Run("basic/"+kind.on+"/"+target.name, func(t *testing.T) {
				reg := &cloudRegistry{realm: garRemote + "/v2/token", redirectOn: kind.on, redirectTo: target.to}
				format := kind.format
				status, err := fetchFromGAR(t, reg, garRepo(format, basic), kind.path)
				if err != nil || status != http.StatusOK {
					t.Fatalf("status=%d err=%v hops=%+v", status, err, reg.recorded())
				}
				for _, h := range reg.landings() {
					if want := basicWant[kind.on][target.name]; h.auth != want {
						t.Errorf("landing %+v: Authorization=%q, want %q", h, h.auth, want)
					}
				}
			})
		}
	}
}

// CA15, R12: two repositories on the same registry host share one client (the
// same forward proxy). The cloud credential never reaches the one without
// remote_auth, and always reaches the one with it, under concurrency.
func TestFetchUpstreamWithDockerHubAuth_Cloud_SharedClientDoesNotLeak(t *testing.T) {
	enableCloudAuth(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	proxyCfg := map[string]any{"http_proxy": "http://forward.example:3128", "https_proxy": "http://forward.example:3128"}
	cloud := garRepo(domain.FormatMaven2, proxyCfg)
	cloud.Name = "t52-gar"
	anonCfg := map[string]any{"remote_url": garRemote}
	for k, v := range proxyCfg {
		anonCfg[k] = v
	}
	anon := &domain.Repository{Name: "t52-anon", Type: domain.TypeProxy, Format: domain.FormatMaven2, ProxyConfig: anonCfg}
	if ClientFor(cloud) != ClientFor(anon) {
		t.Fatal("the two repositories do not share a client")
	}

	reg := &cloudRegistry{realm: garRemote + "/v2/token"}
	client := reg.client()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		for _, repo := range []*domain.Repository{cloud, anon} {
			wg.Add(1)
			go func(repo *domain.Repository, i int) {
				defer wg.Done()
				path := fmt.Sprintf("/%s/a/%d.jar", repo.Name, i)
				resp, err := fetchUpstreamWithDockerHubAuth(context.Background(), repo, client, http.MethodGet, garRemote+path, garRemote, nil)
				if err != nil {
					t.Errorf("%s: %v", repo.Name, err)
					return
				}
				_ = resp.Body.Close()
			}(repo, i)
		}
	}
	wg.Wait()
	var cloudHops, anonHops int
	for _, h := range reg.recorded() {
		switch {
		case strings.HasPrefix(h.path, "/t52-anon/"):
			anonHops++
			if h.auth != "" {
				t.Errorf("t52-anon sent Authorization %q", h.auth)
			}
		case strings.HasPrefix(h.path, "/t52-gar/"):
			cloudHops++
			// Concurrent callers may see more than one token issued; each is
			// the cloud credential.
			if !isCloudCredential(h.auth) {
				t.Errorf("t52-gar sent Authorization %q", h.auth)
			}
		}
	}
	if cloudHops != 20 || anonHops != 20 {
		t.Fatalf("hops: t52-gar=%d t52-anon=%d, want 20 each", cloudHops, anonHops)
	}
}

// isCloudCredential reports Basic "oauth2accesstoken:t52-tok-<n>".
func isCloudCredential(auth string) bool {
	raw, ok := strings.CutPrefix(auth, "Basic ")
	if !ok {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return false
	}
	return strings.HasPrefix(string(dec), "oauth2accesstoken:t52-tok-")
}

func TestWarnTokenFailure_Message(t *testing.T) {
	for _, tc := range []struct {
		name string
		repo *domain.Repository
		want string
	}{
		{"basic", &domain.Repository{Name: "t52-basic", ProxyConfig: map[string]any{"remote_url": garRemote}}, "retrying anonymously"},
		{"gcp", garRepo(domain.FormatDocker, nil), "no anonymous retry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := observeProxyLog(t)
			warnTokenFailure(context.Background(), tc.repo, garRemote+"/v2/token", &tokenEndpointError{status: http.StatusForbidden})
			entries := logs.All()
			if len(entries) != 1 || !strings.Contains(entries[0].Message, tc.want) {
				t.Fatalf("log=%q, want a message with %q", proxyLogText(logs), tc.want)
			}
			if tc.name == "gcp" && strings.Contains(entries[0].Message, "retrying anonymously") {
				t.Fatalf("cloud message promises an anonymous retry: %q", entries[0].Message)
			}
		})
	}
}
