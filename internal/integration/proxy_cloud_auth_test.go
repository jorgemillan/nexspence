//go:build integration

// Proxies with proxyConfig.remote_auth "gcp" end to end: the real router and
// database, an Artifact Registry fake served over TLS as gar.t52.test:443,
// and the cloud token from a fake source (cloudauthtest) or a fake metadata
// server. The cloudauth policy and repoproxy.UpstreamClient are process-wide:
// none of these tests runs in parallel, and each puts both back on cleanup.
package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil/pgtest"
)

const (
	garHost       = "gar.t52.test"
	garRemote     = "https://" + garHost
	garForeign    = "attacker.example"
	garImage      = "t52-proj/t52-docker/img"
	garMavenBase  = garRemote + "/t52-proj/t52-maven"
	garPublicBase = garRemote + "/t52-proj/t52-public"
	garJar        = "/org/t52/app/1.0/app-1.0.jar"
	garAuthFailed = `{"error":"upstream authentication failed"}`
	garEnvelope   = `{"errors":[{"code":"UNKNOWN","message":"upstream authentication failed"}]}`
)

var (
	garManifest = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	garBlob     = []byte("t52 gar layer bytes")
)

// cloudBasic is the credential a gcp proxy sends: Basic oauth2accesstoken.
func cloudBasic(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:"+token))
}

type garHit struct{ Host, Method, Path, Auth string }

// fakeGAR answers like Artifact Registry. Under /v2/ it is a registry whose
// realm, /v2/token on its own host, swaps Basic oauth2accesstoken:<token> for
// a Bearer token; every other path is a Basic-auth repository (Maven, npm,
// PyPI) that wants the same Basic credential, except /t52-proj/t52-public/,
// which serves anyone. It records every request it gets.
type fakeGAR struct {
	mu        sync.Mutex
	hits      []garHit
	realmMode string // "", "401", "403", "503", "cut"

	slowPath    string
	slowStarted chan struct{}
	slowRelease chan struct{}

	// contentStatus, when set, is the answer to a jar or a tarball asked for
	// with the cloud credential (CA34: the token is good, the content is not
	// for it).
	contentStatus int
}

func (g *fakeGAR) recorded() []garHit {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]garHit(nil), g.hits...)
}

func (g *fakeGAR) setRealmMode(mode string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.realmMode = mode
}

func (g *fakeGAR) setContentStatus(status int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.contentStatus = status
}

func (g *fakeGAR) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.hits = append(g.hits, garHit{Host: r.Host, Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization")})
	refuse := g.contentStatus
	g.mu.Unlock()

	switch {
	case r.URL.Path == "/v2/token":
		g.token(w, r)
	case strings.HasPrefix(r.URL.Path, "/v2/"):
		g.registry(w, r)
	case strings.HasPrefix(r.URL.Path, "/t52-proj/t52-public/"):
		g.content(w, r)
	case !hasCloudBasic(r):
		w.Header().Set("WWW-Authenticate", `Basic realm="t52"`)
		w.WriteHeader(http.StatusUnauthorized)
	case refuse != 0 && (strings.HasSuffix(r.URL.Path, ".jar") || strings.HasSuffix(r.URL.Path, ".tgz")):
		w.WriteHeader(refuse)
		fmt.Fprint(w, `{"errors":[{"code":"DENIED","message":"t52-content-refused"}]}`)
	default:
		g.content(w, r)
	}
}

func hasCloudBasic(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	return ok && user == "oauth2accesstoken" && strings.HasPrefix(pass, "t52-tok-")
}

func (g *fakeGAR) token(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	mode := g.realmMode
	g.mu.Unlock()
	switch mode {
	case "cut":
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = conn.Close()
		}
		return
	case "401", "403", "503":
		var code int
		_, _ = fmt.Sscan(mode, &code)
		w.WriteHeader(code)
		fmt.Fprint(w, `{"errors":[{"code":"DENIED","message":"t52-realm-detail"}]}`)
		return
	}
	if !hasCloudBasic(r) || r.URL.Query().Get("scope") == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, pass, _ := r.BasicAuth()
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"token":"t52-bearer-%s","access_token":"t52-bearer-%s"}`, pass, pass)
}

func (g *fakeGAR) registry(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer t52-bearer-t52-tok-") {
		challenge := fmt.Sprintf(`Bearer realm="%s/v2/token",service=%q`, garRemote, garHost)
		if rest, ok := strings.CutPrefix(r.URL.Path, "/v2/"); ok {
			for _, sep := range []string{"/manifests/", "/blobs/"} {
				if i := strings.Index(rest, sep); i > 0 {
					challenge += fmt.Sprintf(`,scope="repository:%s:pull"`, rest[:i])
				}
			}
		}
		w.Header().Set("WWW-Authenticate", challenge)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
		return
	}
	switch {
	case r.URL.Path == "/v2/":
		fmt.Fprint(w, `{}`)
	case strings.HasPrefix(r.URL.Path, "/v2/"+garImage+"/manifests/"):
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", sha256Digest(garManifest))
		_, _ = w.Write(garManifest)
	case r.URL.Path == "/v2/"+garImage+"/blobs/"+sha256Digest(garBlob):
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Docker-Content-Digest", sha256Digest(garBlob))
		_, _ = w.Write(garBlob)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)
	}
}

// garPackument is an npm packument as Artifact Registry serves it: the
// tarball on the registry's own host, under the repository's path.
const garPackument = `{"name":"t52-pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"t52-pkg","version":"1.0.0",` +
	`"dist":{"tarball":"` + garRemote + `/t52-proj/t52-npm/t52-pkg/-/t52-pkg-1.0.0.tgz"}}}}`

// garSimplePage is a PEP 503 page as Artifact Registry serves it: files on
// the registry's own host, under the repository's path.
const garSimplePage = `<html><body><a href="` + garRemote +
	`/t52-proj/t52-pypi/packages/t5/2p/t52pkg-1.0.tar.gz#sha256=deadbeef">t52pkg-1.0.tar.gz</a></body></html>`

func (g *fakeGAR) content(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	slow := g.slowPath != "" && r.URL.Path == g.slowPath
	g.mu.Unlock()
	switch p := r.URL.Path; {
	case slow:
		g.serveSlow(w, r)
	case p == "/t52-proj/t52-npm/t52-pkg":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, garPackument)
	case strings.TrimSuffix(p, "/") == "/t52-proj/t52-pypi/simple/t52pkg":
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, garSimplePage)
	case strings.HasSuffix(p, ".jar"), strings.HasSuffix(p, ".tgz"), strings.HasSuffix(p, ".tar.gz"):
		w.Header().Set("Content-Type", "application/octet-stream")
		fmt.Fprint(w, "artifact:"+p)
	default:
		http.NotFound(w, r)
	}
}

// slowBody is what the slow path serves: its first half goes out at once,
// the rest when the test releases it.
var slowBody = bytes.Repeat([]byte("t52-slow-"), 4096)

func (g *fakeGAR) serveSlow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprint(len(slowBody)))
	half := len(slowBody) / 2
	_, _ = w.Write(slowBody[:half])
	w.(http.Flusher).Flush()
	close(g.slowStarted)
	select {
	case <-g.slowRelease:
	case <-r.Context().Done():
		return
	}
	_, _ = w.Write(slowBody[half:])
}

// garRouter sends the fake registry's hosts to the TLS fake and everything
// else (the loopback httptest upstreams of the Basic and plain proxies) to a
// plain transport.
type garRouter struct{ gar, other http.RoundTripper }

func (r garRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	switch strings.ToLower(req.URL.Hostname()) {
	case garHost, garForeign:
		return r.gar.RoundTrip(req)
	}
	return r.other.RoundTrip(req)
}

// useUpstreamClient installs c as the proxies' upstream client for the rest
// of the test.
func useUpstreamClient(t *testing.T, c *http.Client) {
	t.Helper()
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = c
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
}

// useGAR enables the GCP provider for gar.t52.test, starts the registry fake
// (also reachable as attacker.example, so a request that should never be sent
// there is seen) and routes the proxies' upstream traffic to it.
func useGAR(t *testing.T) (*fakeGAR, *httptest.Server, *http.Client) {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{garHost}})
	gar := &fakeGAR{}
	srv, client := cloudauthtest.NewTLSUpstream(t, gar, []string{garHost, garForeign})
	other := &http.Transport{}
	t.Cleanup(other.CloseIdleConnections)
	useUpstreamClient(t, &http.Client{Transport: garRouter{gar: client.Transport, other: other}})
	return gar, srv, client
}

// createCloudProxy creates a proxy with remote_auth "gcp" through the API.
func createCloudProxy(t *testing.T, format, name, remoteURL string) {
	t.Helper()
	createProxyWithConfig(t, format, name, map[string]any{"remote_url": remoteURL, "remote_auth": "gcp"})
}

func createProxyWithConfig(t *testing.T, format, name string, proxyConfig map[string]any) {
	t.Helper()
	token := login(t, "admin", "admin123")
	body, err := json.Marshal(map[string]any{"name": name, "online": true, "proxyConfig": proxyConfig})
	require.NoError(t, err)
	resp := authReq(t, http.MethodPost, "/service/rest/v1/repositories/"+format+"/proxy", bytes.NewReader(body), token)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create %s proxy %s: %s", format, name, raw)
	t.Cleanup(func() {
		del := authReq(t, http.MethodDelete, "/service/rest/v1/repositories/"+name, nil, token)
		del.Body.Close()
	})
}

// doAs sends a request as token ("" is anonymous) and returns the status,
// headers and body.
func doAs(t *testing.T, method, p, token string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, server(t).URL+p, rd)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, raw
}

// requireNoGARHits fails if the registry fake got any request since from.
func requireNoGARHits(t *testing.T, gar *fakeGAR, from int, msg string) {
	t.Helper()
	hits := gar.recorded()
	require.Empty(t, hits[from:], msg)
}

// ── CA1: OCI pull through the registry, Basic only at the realm ─────

func TestCloudAuth_OCI_PullThroughGAR_RealShape(t *testing.T) {
	gar, _, _ := useGAR(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	createCloudProxy(t, "docker", "t52-gar", garRemote)
	admin := login(t, "admin", "admin123")

	code, hdr, body := doAs(t, http.MethodGet, "/v2/t52-gar/"+garImage+"/manifests/1", admin, nil)
	require.Equal(t, http.StatusOK, code, "manifest: %s", body)
	assert.JSONEq(t, string(garManifest), string(body))
	assert.Equal(t, sha256Digest(garManifest), hdr.Get("Docker-Content-Digest"))

	// By digest, as crane manifest does after resolving the tag.
	code, _, body = doAs(t, http.MethodGet, "/v2/t52-gar/"+garImage+"/manifests/"+sha256Digest(garManifest), admin, nil)
	require.Equal(t, http.StatusOK, code, "manifest by digest: %s", body)

	blobPath := "/v2/t52-gar/" + garImage + "/blobs/" + sha256Digest(garBlob)
	for i := 0; i < 2; i++ {
		code, _, body = doAs(t, http.MethodGet, blobPath, admin, nil)
		require.Equal(t, http.StatusOK, code, "blob pull %d: %s", i+1, body)
		assert.Equal(t, garBlob, body)
	}

	hits := gar.recorded()
	require.NotEmpty(t, hits)
	assert.Empty(t, hits[0].Auth, "the first registry request carries no credential")
	realm, blobHits := 0, 0
	for i, h := range hits {
		if h.Path == "/v2/token" {
			realm++
			assert.Equal(t, cloudBasic("t52-tok-1"), h.Auth, "hit %d: the realm gets Basic oauth2accesstoken", i)
			continue
		}
		assert.False(t, strings.HasPrefix(h.Auth, "Basic "), "hit %d %s: the cloud credential only goes to the realm", i, h.Path)
		if h.Auth != "" {
			assert.Equal(t, "Bearer t52-bearer-t52-tok-1", h.Auth, "hit %d %s", i, h.Path)
		}
		if strings.Contains(h.Path, "/blobs/") && h.Auth != "" {
			blobHits++
		}
	}
	assert.Positive(t, realm, "the realm was asked for a Bearer token")
	assert.Equal(t, 1, blobHits, "the second blob pull is served from the cache")
	assert.Equal(t, 1, tokens.Fetches(), "one cloud token for the whole pull")
}

// ── CA2: Basic-auth formats send the token on every request ─────────

func TestCloudAuth_BasicDirectFormats(t *testing.T) {
	gar, _, _ := useGAR(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	createCloudProxy(t, "maven2", "t52-gar-maven", garMavenBase)
	createCloudProxy(t, "npm", "t52-gar-npm", garRemote+"/t52-proj/t52-npm")
	createCloudProxy(t, "pypi", "t52-gar-pypi", garRemote+"/t52-proj/t52-pypi")

	assert.Equal(t, "artifact:/t52-proj/t52-maven"+garJar, fetchOK(t, "/repository/t52-gar-maven"+garJar))

	pack := fetchOK(t, "/repository/t52-gar-npm/t52-pkg")
	assert.Contains(t, pack, "/repository/t52-gar-npm/", "the tarball is served by the proxy")
	assert.NotContains(t, pack, garHost)
	// The packument's link keeps the registry's whole path (RewritePackument
	// replaces only the scheme and host), so it is not pinned here: the
	// tarball is fetched at the package's own path under the proxy.
	assert.Equal(t, "artifact:/t52-proj/t52-npm/t52-pkg/-/t52-pkg-1.0.0.tgz",
		fetchOK(t, "/repository/t52-gar-npm/t52-pkg/-/t52-pkg-1.0.0.tgz"))

	page := fetchOK(t, "/repository/t52-gar-pypi/simple/t52pkg/")
	assert.Contains(t, page, "/repository/t52-gar-pypi/packages/t5/2p/t52pkg-1.0.tar.gz#sha256=deadbeef")
	assert.NotContains(t, page, garHost)
	assert.Equal(t, "artifact:/t52-proj/t52-pypi/packages/t5/2p/t52pkg-1.0.tar.gz",
		fetchOK(t, "/repository/t52-gar-pypi/packages/t5/2p/t52pkg-1.0.tar.gz"))

	perFormat := map[string]int{}
	for _, h := range gar.recorded() {
		assert.Equal(t, cloudBasic("t52-tok-1"), h.Auth, "%s %s", h.Method, h.Path)
		parts := strings.SplitN(strings.TrimPrefix(h.Path, "/t52-proj/"), "/", 2)
		perFormat[parts[0]]++
	}
	assert.Equal(t, map[string]int{"t52-maven": 1, "t52-npm": 2, "t52-pypi": 2}, perFormat)
	assert.Equal(t, 1, tokens.Fetches())
}

// ── CA4: one token per lifetime, renewed after it expires ───────────

// fakeMetadataServer is a GCE metadata server double that issues
// t52-tok-<n> with expiresIn seconds of life and counts every request.
type fakeMetadataServer struct {
	mu        sync.Mutex
	requests  int
	scopes    []string
	expiresIn int
}

func (m *fakeMetadataServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.requests++
	n := m.requests
	m.scopes = append(m.scopes, r.URL.Query().Get("scopes"))
	expiresIn := m.expiresIn
	m.mu.Unlock()
	if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"access_token":"t52-tok-%d","expires_in":%d,"token_type":"Bearer"}`, n, expiresIn)
}

func (m *fakeMetadataServer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests
}

// useFakeMetadata makes the process's ADC resolve to a fake metadata server:
// no credentials file, no gcloud file, GCE_METADATA_HOST pointing at the
// fake, and nothing resolved or cached yet.
func useFakeMetadata(t *testing.T, expiresIn int) *fakeMetadataServer {
	t.Helper()
	m := &fakeMetadataServer{expiresIn: expiresIn}
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(srv.URL, "http://"))
	cloudauth.ResetForTest()
	t.Cleanup(cloudauth.ResetForTest)
	return m
}

// authsFor returns the Authorization of every registry hit whose path has
// the given prefix.
func authsFor(gar *fakeGAR, prefix string) []string {
	var out []string
	for _, h := range gar.recorded() {
		if strings.HasPrefix(h.Path, prefix) {
			out = append(out, h.Auth)
		}
	}
	return out
}

func getConcurrently(t *testing.T, token string, paths []string) {
	t.Helper()
	base := server(t).URL
	var wg sync.WaitGroup
	codes := make([]int, len(paths))
	for i, p := range paths {
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodGet, base+p, nil)
			if err != nil {
				return
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			codes[i] = resp.StatusCode
		}(i, p)
	}
	wg.Wait()
	for i, c := range codes {
		assert.Equal(t, http.StatusOK, c, "GET %s", paths[i])
	}
}

func jarPaths(repo, batch string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("/repository/%s/org/t52/%s/%d/%s-%d.jar", repo, batch, i, batch, i)
	}
	return out
}

func TestCloudAuth_TokenExpiry(t *testing.T) {
	gar, _, _ := useGAR(t)
	// 4 s of life: renewed 2 s before expiry (half the life, under the 5 s
	// margin), which leaves a 2 s window for 50 requests under -race.
	meta := useFakeMetadata(t, 4)
	createCloudProxy(t, "maven2", "t52-gar-exp", garMavenBase)
	admin := login(t, "admin", "admin123")

	// A download that starts on the first token and finishes on the second.
	slowPath := "/t52-proj/t52-maven/org/t52/slow/1/slow-1.jar"
	gar.mu.Lock()
	gar.slowPath, gar.slowStarted, gar.slowRelease = slowPath, make(chan struct{}), make(chan struct{})
	gar.mu.Unlock()
	released := false
	defer func() {
		if !released {
			close(gar.slowRelease)
		}
	}()
	slowDone := make(chan []byte, 1)
	slowURL := server(t).URL + "/repository/t52-gar-exp/org/t52/slow/1/slow-1.jar"
	go func() {
		req, _ := http.NewRequest(http.MethodGet, slowURL, nil)
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			slowDone <- nil
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		slowDone <- b
	}()

	// Before expiry: 50 concurrent fetches share the first token.
	getConcurrently(t, admin, jarPaths("t52-gar-exp", "before", 50))
	select {
	case <-gar.slowStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow download never reached the upstream")
	}
	for _, a := range authsFor(gar, "/t52-proj/t52-maven/org/t52/") {
		require.Equal(t, cloudBasic("t52-tok-1"), a)
	}
	require.Equal(t, 1, meta.count(), "one metadata request before expiry")

	// After expiry: the next request gets a new token.
	poll := 0
	require.Eventually(t, func() bool {
		poll++
		p := fmt.Sprintf("/repository/t52-gar-exp/org/t52/poll/%d/poll-%d.jar", poll, poll)
		code, _, _ := doAs(t, http.MethodGet, p, admin, nil)
		auths := authsFor(gar, "/t52-proj/t52-maven/org/t52/poll/")
		return code == http.StatusOK && auths[len(auths)-1] == cloudBasic("t52-tok-2")
	}, 10*time.Second, 100*time.Millisecond, "the token is renewed once it is due")
	getConcurrently(t, admin, jarPaths("t52-gar-exp", "after", 50))
	for _, a := range authsFor(gar, "/t52-proj/t52-maven/org/t52/after/") {
		require.Equal(t, cloudBasic("t52-tok-2"), a)
	}
	assert.Equal(t, 2, meta.count(), "one metadata request per token")

	close(gar.slowRelease)
	released = true
	assert.Equal(t, slowBody, <-slowDone, "the download that crossed the expiry completes")
	assert.Equal(t, []string{cloudBasic("t52-tok-1")}, authsFor(gar, slowPath))
	for _, s := range meta.scopes {
		assert.Equal(t, cloudauth.ScopeCloudPlatform, s)
	}
}

// ── CA10: stored values the API refuses fail closed ────────────────

// storeProxyConfig creates a proxy through the API and then rewrites its
// proxy_config straight in the database, as a restore, an import or
// hand-made SQL would, past every API check.
func storeProxyConfig(t *testing.T, format, name, proxyConfig string) {
	t.Helper()
	createProxyWithConfig(t, format, name, map[string]any{"remote_url": garPublicBase})
	tag, err := pgtest.Pool(t).Exec(context.Background(),
		`UPDATE repositories SET proxy_config = $2::jsonb WHERE name = $1`, name, proxyConfig)
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected())
}

func TestCloudAuth_StoredInvalid_FailClosed(t *testing.T) {
	gar, _, _ := useGAR(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	admin := login(t, "admin", "admin123")

	values := map[string]string{
		"foo": `"foo"`, "pad": `" gcp "`, "upper": `"GCP"`, "null": `null`,
		"false": `false`, "one": `1`, "object": `{}`,
	}
	for label, v := range values {
		name := "t52-bad-" + label
		storeProxyConfig(t, "maven2", name, fmt.Sprintf(`{"remote_url":%q,"remote_auth":%s}`, garMavenBase, v))
		code, _, body := doAs(t, http.MethodGet, "/repository/"+name+garJar, admin, nil)
		assert.Equal(t, http.StatusBadGateway, code, "remote_auth %s", v)
		assert.JSONEq(t, garAuthFailed, string(body), "remote_auth %s", v)
	}
	// The registry path answers in the Docker envelope.
	storeProxyConfig(t, "docker", "t52-bad-docker", fmt.Sprintf(`{"remote_url":%q,"remote_auth":"GCP"}`, garRemote))
	code, _, body := doAs(t, http.MethodGet, "/v2/t52-bad-docker/"+garImage+"/manifests/1", admin, nil)
	assert.Equal(t, http.StatusBadGateway, code)
	assert.JSONEq(t, garEnvelope, string(body))

	// (a) A host the list does not allow, as a restored backup could carry.
	storeProxyConfig(t, "maven2", "t52-bad-host", fmt.Sprintf(`{"remote_url":"https://%s/x","remote_auth":"gcp"}`, garForeign))
	code, _, body = doAs(t, http.MethodGet, "/repository/t52-bad-host"+garJar, admin, nil)
	assert.Equal(t, http.StatusBadGateway, code)
	assert.JSONEq(t, garAuthFailed, string(body))

	// (b) A valid repository, then the provider turned off.
	createCloudProxy(t, "maven2", "t52-was-valid", garMavenBase)
	cloudauthtest.Configure(t, cloudauth.Policy{AllowedHosts: []string{garHost}})
	code, _, body = doAs(t, http.MethodGet, "/repository/t52-was-valid"+garJar, admin, nil)
	assert.Equal(t, http.StatusBadGateway, code)
	assert.JSONEq(t, garAuthFailed, string(body))

	requireNoGARHits(t, gar, 0, "nothing is sent for a repository that may not use the cloud credential")
	assert.Zero(t, tokens.Fetches(), "the gate runs before any token is asked for")
}

// ── CA15: two proxies, one host, one forward proxy ─────────────────

type forwardProxy struct {
	mu       sync.Mutex
	connects []string
	authz    []string
}

// newForwardProxy is an HTTP forward proxy that tunnels CONNECT for
// gar.t52.test:443 to target, records what it was asked and refuses anything
// else.
func newForwardProxy(t *testing.T, target string) (*forwardProxy, *url.URL) {
	t.Helper()
	fp := &forwardProxy{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp.mu.Lock()
		fp.connects = append(fp.connects, r.Method+" "+r.Host)
		fp.authz = append(fp.authz, r.Header.Get("Proxy-Authorization"))
		fp.mu.Unlock()
		if r.Method != http.MethodConnect || r.Host != garHost+":443" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", target)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = rw.Flush()
		go func() {
			_, _ = io.Copy(up, rw.Reader)
			_ = up.Close()
		}()
		go func() {
			_, _ = io.Copy(conn, up)
			_ = conn.Close()
		}()
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return fp, u
}

func TestCloudAuth_SharedHostAndForwardProxy(t *testing.T) {
	gar, srv, client := useGAR(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	fp, fpURL := newForwardProxy(t, srv.Listener.Addr().String())
	// The upstream client every proxy without its own proxy settings shares,
	// routed through one forward proxy (the HTTPS_PROXY of a deployment).
	tr := &http.Transport{
		Proxy:           http.ProxyURL(fpURL),
		TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone(),
	}
	t.Cleanup(tr.CloseIdleConnections)
	useUpstreamClient(t, &http.Client{Transport: tr})

	createCloudProxy(t, "maven2", "t52-gar-shared", garMavenBase)
	createProxyRepo(t, "maven2", "t52-anon", garPublicBase)
	admin := login(t, "admin", "admin123")

	var paths []string
	for i := 0; i < 20; i++ {
		paths = append(paths,
			fmt.Sprintf("/repository/t52-gar-shared/org/t52/shared/%d/shared-%d.jar", i, i),
			fmt.Sprintf("/repository/t52-anon/org/t52/shared/%d/shared-%d.jar", i, i))
	}
	getConcurrently(t, admin, paths)

	cloud := authsFor(gar, "/t52-proj/t52-maven/")
	anon := authsFor(gar, "/t52-proj/t52-public/")
	require.Len(t, cloud, 20)
	require.Len(t, anon, 20)
	for _, a := range cloud {
		assert.Equal(t, cloudBasic("t52-tok-1"), a, "t52-gar-shared always sends the token")
	}
	for _, a := range anon {
		assert.Empty(t, a, "t52-anon never sends Authorization")
	}
	assert.Equal(t, 1, tokens.Fetches())

	fp.mu.Lock()
	defer fp.mu.Unlock()
	require.NotEmpty(t, fp.connects, "the traffic went through the forward proxy")
	for i, c := range fp.connects {
		assert.Equal(t, "CONNECT "+garHost+":443", c)
		assert.Empty(t, fp.authz[i], "the forward proxy never sees a credential")
	}
}

// ── CA16, CR12: no gcp repository, no ADC call ──────────────────────

func TestCloudAuth_NoGCPRepos_NoADCCalls(t *testing.T) {
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{garHost}})
	meta := useFakeMetadata(t, 3600)

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "artifact:"+r.URL.Path)
	}))
	t.Cleanup(up.Close)
	createProxyRepo(t, "maven2", "t52-plain", up.URL)
	createProxyWithConfig(t, "maven2", "t52-basic", map[string]any{
		"remote_url": up.URL, "remote_username": "t52-user", "remote_password": "t52-pass",
	})
	acr := newFakePrivateACR(t, "puller", "acr-secret", garManifest, garBlob)
	createAuthedDockerProxy(t, "t52-acr", acr.srv.URL, "puller", "acr-secret")
	admin := login(t, "admin", "admin123")

	assert.Equal(t, "artifact:"+garJar, fetchOK(t, "/repository/t52-plain"+garJar))
	assert.Equal(t, "artifact:"+garJar, fetchOK(t, "/repository/t52-basic"+garJar))
	code, _, body := doAs(t, http.MethodGet, "/v2/t52-acr/team/app/manifests/1.0", admin, nil)
	require.Equal(t, http.StatusOK, code, "%s", body)
	code, _, _ = doAs(t, http.MethodGet, "/service/rest/v1/status/check", "", nil)
	assert.Equal(t, http.StatusOK, code)

	assert.Zero(t, meta.count(), "no request reaches the metadata server")
}

// ── CA7, CA18, CA29, CA30: the repository API round trip ────────────

func repoJSON(t *testing.T, token, name string) map[string]any {
	t.Helper()
	code, _, body := doAs(t, http.MethodGet, "/service/rest/v1/repositories/"+name, token, nil)
	require.Equal(t, http.StatusOK, code, "%s", body)
	var out map[string]any
	require.NoError(t, json.Unmarshal(body, &out))
	return out
}

func proxyConfigOf(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out struct {
		ProxyConfig map[string]any `json:"proxyConfig"`
	}
	require.NoError(t, json.Unmarshal(raw, &out), "%s", raw)
	return out.ProxyConfig
}

func putRepo(t *testing.T, token, format, name string, body map[string]any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	code, _, out := doAs(t, http.MethodPut, "/service/rest/v1/repositories/"+format+"/proxy/"+name, token, raw)
	return code, out
}

func TestCloudAuth_RepoAPI(t *testing.T) {
	gar, _, _ := useGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	admin := login(t, "admin", "admin123")
	wantPC := map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp"}

	// CA18: every answer carries remote_auth and nothing else new.
	createCloudProxy(t, "maven2", "t52-api", garMavenBase)
	fetchOK(t, "/repository/t52-api"+garJar) // a token is now cached
	answers := map[string][]byte{}
	_, _, answers["GET"] = doAs(t, http.MethodGet, "/service/rest/v1/repositories/t52-api", admin, nil)
	_, _, list := doAs(t, http.MethodGet, "/service/rest/v1/repositories?format=maven2", admin, nil)
	var repos []json.RawMessage
	require.NoError(t, json.Unmarshal(list, &repos))
	for _, r := range repos {
		if bytes.Contains(r, []byte(`"name":"t52-api"`)) {
			answers["list"] = r
		}
	}
	code, out := putRepo(t, admin, "maven2", "t52-api", map[string]any{"online": true, "proxyConfig": wantPC})
	require.Equal(t, http.StatusOK, code, "%s", out)
	answers["PUT"] = out
	code, _, answers["PATCH"] = doAs(t, http.MethodPatch, "/service/rest/v1/repositories/t52-api", admin, []byte(`{"online":true}`))
	require.Equal(t, http.StatusOK, code)
	for verb, raw := range answers {
		require.NotNil(t, raw, verb)
		assert.Equal(t, wantPC, proxyConfigOf(t, raw), "%s answer", verb)
		assert.NotContains(t, string(raw), "t52-tok-", verb)
	}
	var stored string
	require.NoError(t, pgtest.Pool(t).QueryRow(context.Background(),
		`SELECT proxy_config::text FROM repositories WHERE name = 't52-api'`).Scan(&stored))
	assert.JSONEq(t, `{"remote_url":"`+garMavenBase+`","remote_auth":"gcp"}`, stored, "no secret in the database")

	// CA7: a PUT that only moves remote_url off the list is refused, and
	// nothing changes.
	before := repoJSON(t, admin, "t52-api")
	code, out = putRepo(t, admin, "maven2", "t52-api", map[string]any{"online": true,
		"proxyConfig": map[string]any{"remote_url": "https://" + garForeign, "remote_auth": "gcp"}})
	assert.Equal(t, http.StatusBadRequest, code, "%s", out)
	assert.Contains(t, string(out), `"error":"invalid input: proxyConfig.remote_url is not allowed for remote_auth \"gcp\"`)
	assert.Equal(t, before, repoJSON(t, admin, "t52-api"))

	// CA30 (b): a PUT without proxyConfig keeps remote_auth.
	code, out = putRepo(t, admin, "maven2", "t52-api", map[string]any{"online": true, "description": "t52"})
	require.Equal(t, http.StatusOK, code, "%s", out)
	assert.Equal(t, "gcp", repoJSON(t, admin, "t52-api")["proxyConfig"].(map[string]any)["remote_auth"])

	// CA30 (a): a PUT whose proxyConfig leaves remote_auth out drops it, and
	// the proxy stops sending the cloud credential.
	code, out = putRepo(t, admin, "maven2", "t52-api", map[string]any{"online": true,
		"proxyConfig": map[string]any{"remote_url": garPublicBase}})
	require.Equal(t, http.StatusOK, code, "%s", out)
	assert.NotContains(t, repoJSON(t, admin, "t52-api")["proxyConfig"], "remote_auth")
	from := len(gar.recorded())
	fetchOK(t, "/repository/t52-api/org/t52/after/1/after-1.jar")
	hits := gar.recorded()[from:]
	require.Len(t, hits, 1)
	assert.Empty(t, hits[0].Auth)

	cloudAuthBasicToGCP(t, admin)
}

// CA29: a gcp proxy holds no Basic credential.
func cloudAuthBasicToGCP(t *testing.T, admin string) {
	t.Helper()
	const r23 = `remote_auth \"gcp\" cannot be combined with remote_username or remote_password`

	// (a) Created with remote_username.
	raw, err := json.Marshal(map[string]any{"name": "t52-r23", "online": true, "proxyConfig": map[string]any{
		"remote_url": garMavenBase, "remote_auth": "gcp", "remote_username": "t52-user"}})
	require.NoError(t, err)
	code, _, out := doAs(t, http.MethodPost, "/service/rest/v1/repositories/maven2/proxy", admin, raw)
	assert.Equal(t, http.StatusBadRequest, code, "%s", out)
	assert.Contains(t, string(out), r23)
	code, _, _ = doAs(t, http.MethodGet, "/service/rest/v1/repositories/t52-r23", admin, nil)
	assert.Equal(t, http.StatusNotFound, code, "nothing was created")

	// (b) A Basic proxy moved to gcp without clearing the stored password.
	createProxyWithConfig(t, "maven2", "t52-basic-to-gcp", map[string]any{
		"remote_url": garMavenBase, "remote_username": "t52-user", "remote_password": "t52-pass"})
	before := repoJSON(t, admin, "t52-basic-to-gcp")
	code, out = putRepo(t, admin, "maven2", "t52-basic-to-gcp", map[string]any{"online": true,
		"proxyConfig": map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp"}})
	assert.Equal(t, http.StatusBadRequest, code, "%s", out)
	assert.Contains(t, string(out), r23)
	assert.Equal(t, before, repoJSON(t, admin, "t52-basic-to-gcp"))

	// (c) The same PUT, clearing the password.
	code, out = putRepo(t, admin, "maven2", "t52-basic-to-gcp", map[string]any{"online": true,
		"proxyConfig": map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp", "remote_password": ""}})
	require.Equal(t, http.StatusOK, code, "%s", out)
	pc := repoJSON(t, admin, "t52-basic-to-gcp")["proxyConfig"].(map[string]any)
	assert.Equal(t, map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp"}, pc)
}

// ── CA21: audit events name the mode and the host ──────────────────

type auditRow struct {
	Action, Result, Entity string
	Context                map[string]any
	raw                    string
}

func auditSince(t *testing.T, id int64) []auditRow {
	t.Helper()
	rows, err := pgtest.Pool(t).Query(context.Background(),
		`SELECT action, result, COALESCE(entity_name, ''), COALESCE(context::text, '{}')
		   FROM audit_events WHERE id > $1 AND action <> 'LOGIN' ORDER BY id`, id)
	require.NoError(t, err)
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		require.NoError(t, rows.Scan(&r.Action, &r.Result, &r.Entity, &r.raw))
		require.NoError(t, json.Unmarshal([]byte(r.raw), &r.Context))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestCloudAuth_AuditEvents(t *testing.T) {
	useGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	admin := login(t, "admin", "admin123")
	var lastID int64
	require.NoError(t, pgtest.Pool(t).QueryRow(context.Background(),
		`SELECT COALESCE(max(id), 0) FROM audit_events`).Scan(&lastID))

	createCloudProxy(t, "maven2", "t52-audit", garMavenBase+"/sub?t52q=1")
	code, out := putRepo(t, admin, "maven2", "t52-audit", map[string]any{"online": true,
		"proxyConfig": map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp"}})
	require.Equal(t, http.StatusOK, code, "%s", out)
	refused, err := json.Marshal(map[string]any{"name": "t52-audit-denied", "online": true, "proxyConfig": map[string]any{
		"remote_url": "https://t52user:t52pw@" + garForeign + "/t52-path?t52q=1", "remote_auth": "gcp"}})
	require.NoError(t, err)
	code, _, out = doAs(t, http.MethodPost, "/service/rest/v1/repositories/maven2/proxy", admin, refused)
	require.Equal(t, http.StatusBadRequest, code, "%s", out)
	for i := 0; i < 10; i++ {
		fetchOK(t, fmt.Sprintf("/repository/t52-audit/org/t52/audit/%d/audit-%d.jar", i, i))
	}

	var events []auditRow
	require.Eventually(t, func() bool {
		events = auditSince(t, lastID)
		return len(events) >= 3
	}, 10*time.Second, 50*time.Millisecond)
	require.Len(t, events, 3, "create, update and the refused create; nothing for serving or for the token")

	// The writes are asynchronous: their order in the table is not the
	// order of the requests.
	byKey := map[string]auditRow{}
	for _, e := range events {
		byKey[e.Action+" "+e.Result+" "+e.Entity] = e
	}
	want := map[string]string{
		"CREATE success t52-audit":       garHost,
		"UPDATE success t52-audit":       garHost,
		"CREATE denied t52-audit-denied": garForeign,
	}
	for key, host := range want {
		e, ok := byKey[key]
		require.True(t, ok, "no %q event in %+v", key, events)
		assert.Equal(t, "gcp", e.Context["remote_auth"], key)
		assert.Equal(t, host, e.Context["remote_host"], key)
		assert.Equal(t, e.Entity, e.Context["repository"], key)
		for _, leak := range []string{"t52user", "t52pw", "t52-path", "t52q", "/sub", "t52-tok-", "https://"} {
			assert.NotContains(t, e.raw, leak, key)
		}
	}
}

// ── CA23, CA31: a gcp member of a docker group ──────────────────────

// nextManifest is what t52-next serves for garImage: another digest than the
// registry's, so an answer says which member served it.
var nextManifest = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","annotations":{"t52":"next"}}`)

// newPlainRegistry serves garImage anonymously, as nextManifest, and counts
// its requests.
func newPlainRegistry(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/v2/"+garImage+"/manifests/") {
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", sha256Digest(nextManifest))
			_, _ = w.Write(nextManifest)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func pushHostedImage(t *testing.T, repo, image, tag, admin string) {
	t.Helper()
	cfg := pushBlob(t, repo, image, []byte(`{"architecture":"amd64","os":"linux"}`), admin)
	layer := pushBlob(t, repo, image, []byte("t52 hosted layer"), admin)
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json",`+
		`"config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":37,"digest":%q},`+
		`"layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":16,"digest":%q}]}`, cfg, layer))
	resp := registryReq(t, http.MethodPut, "/v2/"+repo+"/"+image+"/manifests/"+tag,
		"application/vnd.docker.distribution.manifest.v2+json", manifest, admin)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode, "push manifest: %s", raw)
}

// createGroupRepo creates a group of the given format through the API.
func createGroupRepo(t *testing.T, admin, format, name string, members ...string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"name": name, "online": true,
		"formatConfig": map[string]any{"member_names": members}})
	require.NoError(t, err)
	resp := authReq(t, http.MethodPost, "/service/rest/v1/repositories/"+format+"/group", bytes.NewReader(body), admin)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create %s group %s: %s", format, name, raw)
	t.Cleanup(func() {
		d := authReq(t, http.MethodDelete, "/service/rest/v1/repositories/"+name, nil, admin)
		d.Body.Close()
	})
}

// assertServedByNext checks a group answer that skipped t52-gar-m: t52-next
// served its own manifest, and says so.
func assertServedByNext(t *testing.T, code int, hdr http.Header, body []byte, label string) {
	t.Helper()
	require.Equal(t, http.StatusOK, code, "%s: a gcp member that cannot authenticate is skipped: %s", label, body)
	assert.JSONEq(t, string(nextManifest), string(body), label)
	assert.Equal(t, sha256Digest(nextManifest), hdr.Get("Docker-Content-Digest"), label)
	assert.Equal(t, "t52-next", hdr.Get("X-Nexspence-Source"), label)
}

// assertOpaque502 checks the gcp member's own fixed 502 in the Docker
// envelope: never a 401 or a 404, and no detail or member name in the body.
func assertOpaque502(t *testing.T, code int, body []byte, label string) {
	t.Helper()
	require.Equal(t, http.StatusBadGateway, code, "%s: never a 401 or a 404: %s", label, body)
	assert.JSONEq(t, garEnvelope, string(body), label)
	for _, leak := range []string{"t52-detail", "t52-realm-detail", "t52-tok-", "t52-gar-m", "t52-h", "t52-next", "t52-grp"} {
		assert.NotContains(t, string(body), leak, label)
	}
}

// R20: a gcp member that cannot authenticate is an upstream failure like any
// other (#848). t52-grp asks t52-next after it; t52-grp1 has nothing after it
// and answers the member's own 502.
func TestCloudAuth_GroupSkipsMemberThatCannotAuthenticate(t *testing.T) {
	gar, _, _ := useGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	admin := login(t, "admin", "admin123")
	next, nextHits := newPlainRegistry(t)

	createDockerHosted(t, "t52-h", admin)
	pushHostedImage(t, "t52-h", "team/hosted", "1", admin)
	createCloudProxy(t, "docker", "t52-gar-m", garRemote)
	createProxyRepo(t, "docker", "t52-next", next.URL)
	createGroupRepo(t, admin, "docker", "t52-grp", "t52-h", "t52-gar-m", "t52-next")
	createGroupRepo(t, admin, "docker", "t52-grp1", "t52-h", "t52-gar-m")
	reader := selectorUser(t, admin, "t52-grp-reader", `repository == "t52-grp"`, "read", "browse")
	reader1 := selectorUser(t, admin, "t52-grp1-reader", `repository == "t52-grp1"`, "read", "browse")

	code, _, body := doAs(t, http.MethodGet, "/v2/t52-grp/team/hosted/manifests/1", reader, nil)
	assert.Equal(t, http.StatusOK, code, "hosted image through the group: %s", body)
	code, _, body = doAs(t, http.MethodGet, "/v2/t52-grp/"+garImage+"/manifests/1", reader, nil)
	assert.Equal(t, http.StatusOK, code, "registry image through the group: %s", body)
	assert.JSONEq(t, string(garManifest), string(body))
	require.Zero(t, nextHits.Load(), "the gcp member answered first")

	// CA23: the token source is down. Nothing is sent to the registry; t52-grp
	// is served by t52-next, and t52-grp1, with nothing else to ask, answers
	// the member's opaque 502.
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	from := len(gar.recorded())
	code, hdr, body := doAs(t, http.MethodGet, "/v2/t52-grp/"+garImage+"/manifests/2", reader, nil)
	assertServedByNext(t, code, hdr, body, "token down via t52-grp")
	assert.Positive(t, nextHits.Load(), "t52-next is asked after the gcp member")
	code, _, body = doAs(t, http.MethodGet, "/v2/t52-grp1/"+garImage+"/manifests/2", reader1, nil)
	assertOpaque502(t, code, body, "token down via t52-grp1")
	requireNoGARHits(t, gar, from, "nothing is sent without a token")

	// CA31: the realm refuses or fails. Through t52-grp, t52-next serves;
	// through t52-grp1 and directly, a 502 in the Docker envelope. Never an
	// anonymous realm request, and nothing without Authorization after the
	// challenge.
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	for _, mode := range []string{"401", "403", "503", "cut"} {
		gar.setRealmMode(mode)
		tag := "/manifests/r" + mode

		before := nextHits.Load()
		from := len(gar.recorded())
		code, hdr, body := doAs(t, http.MethodGet, "/v2/t52-grp/"+garImage+tag, reader, nil)
		assertServedByNext(t, code, hdr, body, "realm "+mode+" via t52-grp")
		assert.Greater(t, nextHits.Load(), before, "realm %s: t52-next is asked", mode)
		assertCloudRealmHits(t, gar.recorded()[from:], mode+" via t52-grp")

		for _, via := range []struct{ repo, token string }{{"t52-grp1", reader1}, {"t52-gar-m", admin}} {
			from := len(gar.recorded())
			code, _, body := doAs(t, http.MethodGet, "/v2/"+via.repo+"/"+garImage+tag, via.token, nil)
			assertOpaque502(t, code, body, "realm "+mode+" via "+via.repo)
			assertCloudRealmHits(t, gar.recorded()[from:], mode+" via "+via.repo)
		}
	}
}

// ── CA34: a good token, and the registry refuses the content ────────

// newContentUpstream serves every jar and tarball anonymously as
// "central:<path>", or answers status to everything when status is not 0.
func newContentUpstream(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case status != 0:
			w.WriteHeader(status)
		case strings.HasSuffix(r.URL.Path, ".jar"), strings.HasSuffix(r.URL.Path, ".tgz"):
			w.Header().Set("Content-Type", "application/octet-stream")
			fmt.Fprint(w, "central:"+r.URL.Path)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// CA34: the token is good and the registry refuses the jar or the tarball.
// Straight at the gcp proxy that is the answer, as with a Basic proxy in front
// of an upstream that refuses the same way; through a group it is #848's
// upstream failure — skipped, and reported generically when nothing else
// serves. No body carries the cloud token.
func TestCloudAuth_GroupValidTokenUpstreamRefusal(t *testing.T) {
	gar, _, _ := useGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	admin := login(t, "admin", "admin123")
	central := newContentUpstream(t, 0)

	for _, f := range []struct{ format, remote, kind string }{
		{"maven2", garMavenBase, "mvn"},
		{"npm", garRemote + "/t52-proj/t52-npm", "npm"},
	} {
		createCloudProxy(t, f.format, "t52-ca34-gcp-"+f.kind, f.remote)
		createProxyRepo(t, f.format, "t52-ca34-central-"+f.kind, central.URL)
		createGroupRepo(t, admin, f.format, "t52-ca34-gc-"+f.kind, "t52-ca34-gcp-"+f.kind, "t52-ca34-central-"+f.kind)
		createGroupRepo(t, admin, f.format, "t52-ca34-g-"+f.kind, "t52-ca34-gcp-"+f.kind)
	}

	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		refusing := newContentUpstream(t, status)
		gar.setContentStatus(status)
		for _, f := range []struct{ format, kind, path string }{
			{"maven2", "mvn", fmt.Sprintf("/org/t52/refused/%d/refused-%d.jar", status, status)},
			{"npm", "npm", fmt.Sprintf("/t52-pkg/-/t52-pkg-1.0.%d.tgz", status)},
		} {
			label := fmt.Sprintf("%s %d", f.kind, status)
			basic := fmt.Sprintf("t52-ca34-basic-%s-%d", f.kind, status)
			createProxyRepo(t, f.format, basic, refusing.URL)

			from := len(gar.recorded())
			code, _, direct := doAs(t, http.MethodGet, "/repository/t52-ca34-gcp-"+f.kind+f.path, admin, nil)
			basicCode, _, _ := doAs(t, http.MethodGet, "/repository/"+basic+f.path, admin, nil)
			assert.Equal(t, status, code, "%s: straight at the gcp proxy: %s", label, direct)
			assert.Equal(t, basicCode, code, "%s: the gcp proxy answers what a Basic proxy answers", label)
			assert.NotEmpty(t, gar.recorded()[from:], "%s: the registry was asked", label)

			code, hdr, served := doAs(t, http.MethodGet, "/repository/t52-ca34-gc-"+f.kind+f.path, admin, nil)
			require.Equal(t, http.StatusOK, code, "%s: [gcp, central]: %s", label, served)
			assert.Equal(t, "central:"+f.path, string(served), label)
			assert.Equal(t, "t52-ca34-central-"+f.kind, hdr.Get("X-Nexspence-Source"), label)

			code, _, alone := doAs(t, http.MethodGet, "/repository/t52-ca34-g-"+f.kind+f.path, admin, nil)
			require.Equal(t, http.StatusBadGateway, code, "%s: [gcp]: %s", label, alone)
			assert.Contains(t, string(alone),
				fmt.Sprintf(`member \"t52-ca34-gcp-%s\" could not answer: its upstream answered %d`, f.kind, status), label)

			for _, b := range [][]byte{direct, served, alone} {
				assert.NotContains(t, string(b), "t52-tok-", label)
			}
		}
	}
}

// assertCloudRealmHits checks a failed cloud OCI flow: the realm always got
// the cloud credential, and once it was asked nothing went out without
// Authorization.
func assertCloudRealmHits(t *testing.T, hits []garHit, label string) {
	t.Helper()
	realmAsked := false
	for i, h := range hits {
		if h.Path == "/v2/token" {
			realmAsked = true
			assert.Equal(t, cloudBasic("t52-tok-1"), h.Auth, "%s: realm hit %d", label, i)
			continue
		}
		assert.False(t, strings.HasPrefix(h.Auth, "Basic "), "%s: hit %d %s", label, i, h.Path)
		if realmAsked {
			assert.NotEmpty(t, h.Auth, "%s: hit %d %s after the challenge", label, i, h.Path)
		}
	}
	assert.True(t, realmAsked, "%s: the realm was asked", label)
}

// ── CA24, CR4: only an administrator manages a gcp proxy ────────────

func TestCloudAuth_AdminOnly(t *testing.T) {
	useGAR(t)
	admin := login(t, "admin", "admin123")
	createCloudProxy(t, "maven2", "t52-adm", garMavenBase)
	before := repoJSON(t, admin, "t52-adm")

	dev := loginAsDeveloper(t, admin, "t52-adm-dev")
	code, devToken := mintToken(t, dev, `{"name":"t52-dev-token"}`)
	require.Equal(t, http.StatusCreated, code)
	require.True(t, strings.HasPrefix(devToken, "nxs_"), "an API token")

	create, _ := json.Marshal(map[string]any{"name": "t52-adm-new", "online": true,
		"proxyConfig": map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp"}})
	update, _ := json.Marshal(map[string]any{"online": true,
		"proxyConfig": map[string]any{"remote_url": garMavenBase, "remote_auth": "gcp"}})
	ops := []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPost, "/service/rest/v1/repositories/maven2/proxy", create},
		{http.MethodPut, "/service/rest/v1/repositories/maven2/proxy/t52-adm", update},
		{http.MethodPatch, "/service/rest/v1/repositories/t52-adm", []byte(`{"online":false}`)},
		{http.MethodDelete, "/service/rest/v1/repositories/t52-adm", nil},
	}
	callers := []struct {
		who, token string
		want       int
	}{
		{"anonymous", "", http.StatusUnauthorized},
		{"nx-developer", dev, http.StatusForbidden},
		{"nx-developer API token", devToken, http.StatusForbidden},
	}
	for _, c := range callers {
		for _, op := range ops {
			code, _, body := doAs(t, op.method, op.path, c.token, op.body)
			assert.Equal(t, c.want, code, "%s %s as %s: %s", op.method, op.path, c.who, body)
		}
	}
	assert.Equal(t, before, repoJSON(t, admin, "t52-adm"), "nothing changed")
	code, _, _ = doAs(t, http.MethodGet, "/service/rest/v1/repositories/t52-adm-new", admin, nil)
	assert.Equal(t, http.StatusNotFound, code, "nothing was created")
}

// ── CR9: a gcp proxy still refuses writes ───────────────────────────

func TestCloudAuth_ProxyStill405(t *testing.T) {
	gar, _, _ := useGAR(t)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	admin := login(t, "admin", "admin123")

	writes := []struct {
		format, method, path string
	}{
		{"docker", http.MethodPost, "/v2/%s/t52/img/blobs/uploads/"},
		{"maven2", http.MethodPut, "/repository/%s" + garJar},
		{"npm", http.MethodPut, "/repository/%s/t52-pkg"},
	}
	for _, w := range writes {
		cloudName, plainName := "t52-405-"+w.format, "t52-405-plain-"+w.format
		createCloudProxy(t, w.format, cloudName, garRemote+"/t52-proj/t52-"+w.format)
		createProxyRepo(t, w.format, plainName, plain.URL)

		cloudCode, _, body := doAs(t, w.method, fmt.Sprintf(w.path, cloudName), admin, []byte(`{"name":"t52-pkg"}`))
		plainCode, _, _ := doAs(t, w.method, fmt.Sprintf(w.path, plainName), admin, []byte(`{"name":"t52-pkg"}`))
		assert.Equal(t, http.StatusMethodNotAllowed, cloudCode, "%s %s: %s", w.format, w.method, body)
		assert.Equal(t, plainCode, cloudCode, "%s: same answer as a proxy without remote_auth", w.format)
	}
	requireNoGARHits(t, gar, 0, "a refused write sends nothing upstream")
	assert.Zero(t, tokens.Fetches())
}

// ── CR1: proxies without remote_auth send what they always sent ─────

type headerLog struct {
	mu   sync.Mutex
	seen []string
}

func (l *headerLog) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, s)
}

func (l *headerLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seen...)
}

// newForeignRealmRegistry is a registry whose token realm lives on another
// host and serves anonymous tokens. It logs the Authorization of every
// registry and realm request.
func newForeignRealmRegistry(t *testing.T) (*httptest.Server, *headerLog) {
	t.Helper()
	log := &headerLog{}
	realm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add("realm " + r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token":"t52-foreign-bearer"}`)
	}))
	t.Cleanup(realm.Close)
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add("registry " + r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer t52-foreign-bearer" {
			w.Header().Set("WWW-Authenticate",
				fmt.Sprintf(`Bearer realm="%s/token",service="t52",scope="repository:team/app:pull"`, realm.URL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", sha256Digest(garManifest))
		_, _ = w.Write(garManifest)
	}))
	t.Cleanup(reg.Close)
	return reg, log
}

func TestCloudAuth_BasicHeadersUnchanged(t *testing.T) {
	// The provider is on and a token is at hand: none of it may reach a
	// proxy that does not ask for it.
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{garHost}})
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	admin := login(t, "admin", "admin123")

	seen := &headerLog{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r.URL.Path + " " + r.Header.Get("Authorization"))
		fmt.Fprint(w, "artifact:"+r.URL.Path)
	}))
	t.Cleanup(up.Close)
	createProxyRepo(t, "maven2", "t52-cr1-none", up.URL+"/none")
	createProxyWithConfig(t, "maven2", "t52-cr1-basic", map[string]any{
		"remote_url": up.URL + "/basic", "remote_username": "t52-user", "remote_password": "t52-pass"})
	fetchOK(t, "/repository/t52-cr1-none"+garJar)
	fetchOK(t, "/repository/t52-cr1-basic"+garJar)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("t52-user:t52-pass"))
	assert.Equal(t, []string{"/none" + garJar + " ", "/basic" + garJar + " " + basic}, seen.all())

	// OCI with the realm on another host: the realm never gets the Basic
	// credential, with or without one on the proxy.
	reg, log := newForeignRealmRegistry(t)
	createProxyRepo(t, "docker", "t52-cr1-oci-none", reg.URL)
	createAuthedDockerProxy(t, "t52-cr1-oci-basic", reg.URL, "t52-user", "t52-pass")
	for _, name := range []string{"t52-cr1-oci-none", "t52-cr1-oci-basic"} {
		code, _, body := doAs(t, http.MethodGet, "/v2/"+name+"/team/app/manifests/1", admin, nil)
		require.Equal(t, http.StatusOK, code, "%s: %s", name, body)
	}
	for _, l := range log.all() {
		if strings.HasPrefix(l, "realm ") {
			assert.Equal(t, "realm ", l, "a foreign realm never gets a credential")
		}
		assert.NotContains(t, l, "oauth2accesstoken")
	}
	assert.Zero(t, tokens.Fetches(), "no cloud token for proxies without remote_auth")
}
