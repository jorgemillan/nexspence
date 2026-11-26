package repoproxy

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
)

// These tests pin what a proxy without proxyConfig.remote_auth sends upstream
// today, so the cloud credential mode cannot change it. "" is the same as an
// absent key.

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestSetUpstreamAuth_NoRemoteAuth_Unchanged(t *testing.T) {
	basic := map[string]any{
		"remote_url":      "https://registry.example",
		"remote_username": "deploy",
		"remote_password": "s3cret",
	}
	with := func(cfg map[string]any, extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range cfg {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	dl := "https://static.example/api/v1/crates"
	tests := []struct {
		name    string
		cfg     map[string]any
		url     string
		trusted []string
		preset  string
		want    string
	}{
		{"basic on remote_url host", basic, "https://registry.example/a/b.jar", nil, "", basicHeader("deploy", "s3cret")},
		{"basic with explicit default port", basic, "https://registry.example:443/a/b.jar", nil, "", basicHeader("deploy", "s3cret")},
		{"basic host is case-insensitive", basic, "https://REGISTRY.example/a/b.jar", nil, "", basicHeader("deploy", "s3cret")},
		{"basic never to another host", basic, "https://other.example/a/b.jar", nil, "", ""},
		{"basic never to a subdomain", basic, "https://sub.registry.example/a/b.jar", nil, "", ""},
		{"basic never to another port", basic, "https://registry.example:8443/a/b.jar", nil, "", ""},
		{"basic never on a downgrade", basic, "http://registry.example/a/b.jar", nil, "", ""},
		{"existing Authorization wins", basic, "https://registry.example/a/b.jar", nil, "Bearer upstream-token", "Bearer upstream-token"},
		{"username without password", with(basic, map[string]any{"remote_password": nil}), "https://registry.example/a", nil, "", basicHeader("deploy", "")},
		{"empty remote_auth is basic", with(basic, map[string]any{"remote_auth": ""}), "https://registry.example/a", nil, "", basicHeader("deploy", "s3cret")},
		{"http remote_url keeps sending", with(basic, map[string]any{"remote_url": "http://registry.example"}), "http://registry.example/a", nil, "", basicHeader("deploy", "s3cret")},
		{"no credentials", map[string]any{"remote_url": "https://registry.example"}, "https://registry.example/a", nil, "", ""},
		{"no credentials, empty remote_auth", map[string]any{"remote_url": "https://registry.example", "remote_auth": ""}, "https://registry.example/a", nil, "", ""},
		{"blank username", with(basic, map[string]any{"remote_username": "  "}), "https://registry.example/a", nil, "", ""},
		{"no remote_url", map[string]any{"remote_username": "deploy"}, "https://registry.example/a", nil, "", ""},
		{"cargo dl without trust", basic, dl + "/serde/1.0.0/download", nil, "", ""},
		{"cargo dl trusted", basic, dl + "/serde/1.0.0/download", []string{dl}, "", basicHeader("deploy", "s3cret")},
		{"cargo http dl under https remote", basic, "http://static.example/api/v1/crates/serde/1.0.0/download", []string{"http://static.example/api/v1/crates"}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &domain.Repository{Name: "inv", Type: domain.TypeProxy, Format: domain.FormatMaven2, ProxyConfig: tt.cfg}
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
			SetUpstreamAuth(req, repo)
			if got := req.Header.Get("Authorization"); got != tt.want {
				t.Fatalf("Authorization=%q, want %q", got, tt.want)
			}
			if n := len(req.Header.Values("Authorization")); n > 1 {
				t.Fatalf("Authorization set %d times", n)
			}
		})
	}

	t.Run("nil request or repo", func(t *testing.T) {
		SetUpstreamAuth(nil, &domain.Repository{ProxyConfig: basic})
		req, err := http.NewRequest(http.MethodGet, "https://registry.example/a", nil)
		if err != nil {
			t.Fatal(err)
		}
		SetUpstreamAuth(req, nil)
		if got := req.Header.Get("Authorization"); got != "" {
			t.Fatalf("Authorization=%q with a nil repo", got)
		}
	})
}

// ociHop is one request the fake registry saw.
type ociHop struct {
	host string
	path string
	auth string
}

// fakeOCIRegistry answers like a private registry: the manifest needs a Bearer
// token, and the token realm answers with the statuses the test queues.
type fakeOCIRegistry struct {
	mu          sync.Mutex
	hops        []ociHop
	challenge   string
	realmStatus []int // one per token request; 200 when exhausted
	anonymousOK bool  // manifest without Authorization answers 200
}

func (f *fakeOCIRegistry) roundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hops = append(f.hops, ociHop{host: req.URL.Host, path: req.URL.Path, auth: req.Header.Get("Authorization")})
	res := &http.Response{Header: make(http.Header), Request: req, Body: io.NopCloser(strings.NewReader(""))}
	switch {
	case strings.HasSuffix(req.URL.Path, "/token"):
		status := http.StatusOK
		if len(f.realmStatus) > 0 {
			status = f.realmStatus[0]
			f.realmStatus = f.realmStatus[1:]
		}
		res.StatusCode = status
		if status == http.StatusOK {
			res.Body = io.NopCloser(strings.NewReader(`{"token":"registry-token"}`))
		}
	case req.Header.Get("Authorization") == "Bearer registry-token":
		res.StatusCode = http.StatusOK
		res.Body = io.NopCloser(strings.NewReader("manifest"))
	case req.Header.Get("Authorization") == "" && f.anonymousOK:
		res.StatusCode = http.StatusOK
		res.Body = io.NopCloser(strings.NewReader("anonymous"))
	default:
		res.StatusCode = http.StatusUnauthorized
		res.Header.Set("WWW-Authenticate", f.challenge)
	}
	return res, nil
}

func TestFetchUpstreamWithDockerHubAuth_NoRemoteAuth_Unchanged(t *testing.T) {
	const (
		remote   = "https://registry.example"
		manifest = "/v2/team/app/manifests/1.0"
	)
	creds := basicHeader("puller", "s3cret")
	sameHost := `Bearer realm="https://registry.example/token",service="registry.example",scope="repository:team/app:pull"`
	otherHost := `Bearer realm="https://auth.example/token",service="registry.example",scope="repository:team/app:pull"`
	noScope := `Bearer realm="https://registry.example/token",service="registry.example"`
	basicCfg := map[string]any{"remote_url": remote, "remote_username": "puller", "remote_password": "s3cret"}
	emptyAuthCfg := map[string]any{"remote_url": remote, "remote_username": "puller", "remote_password": "s3cret", "remote_auth": ""}
	anonCfg := map[string]any{"remote_url": remote}

	tests := []struct {
		name        string
		format      domain.RepoFormat
		cfg         map[string]any
		path        string
		challenge   string
		realmStatus []int
		anonymousOK bool
		wantStatus  int
		want        []ociHop
	}{
		{
			name: "realm on the same host gets Basic, retry carries only Bearer", format: domain.FormatDocker, cfg: basicCfg,
			path: manifest, challenge: sameHost, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", manifest, creds},
				{"registry.example", "/token", creds},
				{"registry.example", manifest, "Bearer registry-token"},
			},
		},
		{
			name: "empty remote_auth is the same flow", format: domain.FormatDocker, cfg: emptyAuthCfg,
			path: manifest, challenge: sameHost, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", manifest, creds},
				{"registry.example", "/token", creds},
				{"registry.example", manifest, "Bearer registry-token"},
			},
		},
		{
			name: "realm on another host is asked anonymously", format: domain.FormatDocker, cfg: basicCfg,
			path: manifest, challenge: otherHost, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", manifest, creds},
				{"auth.example", "/token", ""},
				{"registry.example", manifest, "Bearer registry-token"},
			},
		},
		{
			name: "rejected credentials get one anonymous token request", format: domain.FormatDocker, cfg: basicCfg,
			path: manifest, challenge: sameHost, realmStatus: []int{http.StatusUnauthorized, http.StatusOK}, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", manifest, creds},
				{"registry.example", "/token", creds},
				{"registry.example", "/token", ""},
				{"registry.example", manifest, "Bearer registry-token"},
			},
		},
		{
			name: "no token at all repeats the request without Authorization", format: domain.FormatDocker, cfg: basicCfg,
			path: manifest, challenge: sameHost, realmStatus: []int{http.StatusForbidden, http.StatusUnauthorized}, anonymousOK: true, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", manifest, creds},
				{"registry.example", "/token", creds},
				{"registry.example", "/token", ""},
				{"registry.example", manifest, ""},
			},
		},
		{
			name: "realm 503 is not a verdict on the credentials", format: domain.FormatDocker, cfg: basicCfg,
			path: manifest, challenge: sameHost, realmStatus: []int{http.StatusServiceUnavailable}, wantStatus: http.StatusUnauthorized,
			want: []ociHop{
				{"registry.example", manifest, creds},
				{"registry.example", "/token", creds},
				{"registry.example", manifest, ""},
			},
		},
		{
			name: "challenge without a scope repeats without Authorization", format: domain.FormatDocker, cfg: basicCfg,
			path: "/v2/_catalog", challenge: noScope, anonymousOK: true, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", "/v2/_catalog", creds},
				{"registry.example", "/v2/_catalog", ""},
			},
		},
		{
			name: "no credentials", format: domain.FormatDocker, cfg: anonCfg,
			path: manifest, challenge: sameHost, wantStatus: http.StatusOK,
			want: []ociHop{
				{"registry.example", manifest, ""},
				{"registry.example", "/token", ""},
				{"registry.example", manifest, "Bearer registry-token"},
			},
		},
		{
			name: "non-OCI format keeps the 401", format: domain.FormatMaven2, cfg: basicCfg,
			path: "/a/b.jar", challenge: sameHost, wantStatus: http.StatusUnauthorized,
			want: []ociHop{
				{"registry.example", "/a/b.jar", creds},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := &fakeOCIRegistry{challenge: tt.challenge, realmStatus: tt.realmStatus, anonymousOK: tt.anonymousOK}
			client := &http.Client{Transport: tokenRedirectTransport(reg.roundTrip), CheckRedirect: UpstreamClient.CheckRedirect}
			repo := &domain.Repository{Name: "inv-oci", Type: domain.TypeProxy, Format: tt.format, ProxyConfig: tt.cfg}
			resp, err := fetchUpstreamWithDockerHubAuth(context.Background(), repo, client, http.MethodGet, remote+tt.path, remote, nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status=%d, want %d", resp.StatusCode, tt.wantStatus)
			}
			reg.mu.Lock()
			defer reg.mu.Unlock()
			if len(reg.hops) != len(tt.want) {
				t.Fatalf("hops=%+v, want %+v", reg.hops, tt.want)
			}
			for i, hop := range reg.hops {
				if hop != tt.want[i] {
					t.Errorf("hop %d = %+v, want %+v", i, hop, tt.want[i])
				}
			}
		})
	}
}

// The cache fill key and the blob key depend on the repository name and path
// alone: remote_auth must not move an artifact or split a single-flight fill.
func TestFillKey_UnchangedForCloudRepos(t *testing.T) {
	plain := &domain.Repository{Name: "inv-cache", Type: domain.TypeProxy, Format: domain.FormatMaven2,
		ProxyConfig: map[string]any{"remote_url": "https://europe-west1-maven.pkg.dev/p/r"}}
	cloud := &domain.Repository{Name: "inv-cache", Type: domain.TypeProxy, Format: domain.FormatMaven2,
		ProxyConfig: map[string]any{"remote_url": "https://europe-west1-maven.pkg.dev/p/r", "remote_auth": "gcp"}}
	const path = "/com/example/lib/1.0/lib-1.0.jar"

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)
	c.Request.Header.Set("Accept", "application/java-archive")
	c.Request.Header.Set("If-None-Match", `"etag-1"`)

	if a, b := fillKey(c, plain.Name, path), fillKey(c, cloud.Name, path); a != b {
		t.Fatalf("fill key changed with remote_auth: %q vs %q", a, b)
	}
	want := base.BlobKey("inv-cache", path)
	if got := base.BlobKey(cloud.Name, path); got != want {
		t.Fatalf("blob key changed with remote_auth: %q vs %q", got, want)
	}
	if !strings.HasPrefix(fillKey(c, cloud.Name, path), want+"\x00") {
		t.Fatal("fill key no longer starts with the blob key")
	}
}
