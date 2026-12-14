package repoproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/netguard"
)

// The layout of an OCI remote_url path is remembered per remote_url for the
// life of the process, and httptest hands out ports again. Every test, and
// every run of it, takes a path of its own.
var ociPathRuns atomic.Int64

func freshOCIPath(name string) string {
	return fmt.Sprintf("/%s-%d/repo", name, ociPathRuns.Add(1))
}

func ociPathRepo(remote string) *domain.Repository {
	return &domain.Repository{
		ID: "pathmode", Name: "pathmode", Format: domain.FormatDocker, Type: domain.TypeProxy,
		ProxyConfig: map[string]any{"remote_url": remote},
	}
}

func withOCIPathCredentials(repo *domain.Repository) *domain.Repository {
	repo.ProxyConfig["remote_username"] = "puller"
	repo.ProxyConfig[domain.RemotePasswordKey] = "probe-secret"
	return repo
}

// useOCIPathClient points the shared upstream client at c for the test.
// Repositories without an outbound proxy of their own use it.
func useOCIPathClient(t *testing.T, c *http.Client) {
	t.Helper()
	prev := UpstreamClient
	UpstreamClient = c
	t.Cleanup(func() { UpstreamClient = prev })
}

// useUnguardedOCIPathClient lets the probe reach loopback test servers, with
// the production redirect policy.
func useUnguardedOCIPathClient(t *testing.T) {
	t.Helper()
	useOCIPathClient(t, &http.Client{CheckRedirect: redirectPolicy})
}

// ociPathUpstream is an upstream that counts the requests to each path and
// keeps the headers of the last one.
type ociPathUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
	last http.Header
}

func newOCIPathUpstream(t *testing.T, handler http.HandlerFunc) *ociPathUpstream {
	t.Helper()
	up := &ociPathUpstream{hits: map[string]int{}}
	up.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.hits[r.URL.Path]++
		up.last = r.Header.Clone()
		up.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(up.Close)
	return up
}

func (up *ociPathUpstream) count(path string) int {
	up.mu.Lock()
	defer up.mu.Unlock()
	return up.hits[path]
}

func (up *ociPathUpstream) total() int {
	up.mu.Lock()
	defer up.mu.Unlock()
	n := 0
	for _, c := range up.hits {
		n += c
	}
	return n
}

func (up *ociPathUpstream) lastHeader() http.Header {
	up.mu.Lock()
	defer up.mu.Unlock()
	return up.last.Clone()
}

// probeVerdict probes remote the way ResolveOCIPathMode does and classifies
// the answer.
func probeVerdict(ctx context.Context, repo *domain.Repository, remote string) (ociPathVerdict, ociPathProbe) {
	p := probeOCIPath(ctx, tokenRedirectClient(ClientFor(repo)), repo, remote)
	return classifyOCIPathProbe(p.status, p.header, p.err), p
}

func verdictName(v ociPathVerdict) string {
	switch v {
	case ociPathVerdictFront:
		return "front"
	case ociPathVerdictPrefix:
		return "prefix"
	default:
		return "indeterminate"
	}
}

func answer(status int, headers ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
	}
}

// The detection rule: what <remote_url>/v2/ answers decides whether the path
// is in front of the API (a registry answered) or the start of the image name.
func TestClassifyOCIPathProbe(t *testing.T) {
	useUnguardedOCIPathClient(t)
	const api = "Docker-Distribution-API-Version"
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    ociPathVerdict
	}{
		{"200 with the API version header", answer(http.StatusOK, api, "registry/2.0"), ociPathVerdictFront},
		{"401 Bearer", answer(http.StatusUnauthorized, "WWW-Authenticate", `Bearer realm="https://auth.example/token"`), ociPathVerdictFront},
		{"401 Basic", answer(http.StatusUnauthorized, "WWW-Authenticate", `Basic realm="registry"`), ociPathVerdictFront},
		{"401 Basic with the API version header (Nexus)", answer(http.StatusUnauthorized, "WWW-Authenticate", `basic realm="Sonatype Nexus"`, "docker-distribution-api-version", "registry/2.0"), ociPathVerdictFront},
		{"200 JSON without the header", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}, ociPathVerdictFront},
		{"200 without Content-Type", func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["Content-Type"] = nil
			w.WriteHeader(http.StatusOK)
		}, ociPathVerdictFront},
		{"200 HTML", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>sign in</html>"))
		}, ociPathVerdictPrefix},
		{"404", answer(http.StatusNotFound), ociPathVerdictPrefix},
		{"401 without challenge or header", answer(http.StatusUnauthorized), ociPathVerdictPrefix},
		{"400", answer(http.StatusBadRequest), ociPathVerdictPrefix},
		{"403", answer(http.StatusForbidden), ociPathVerdictPrefix},
		{"405", answer(http.StatusMethodNotAllowed), ociPathVerdictPrefix},
		{"429", answer(http.StatusTooManyRequests), ociPathVerdictIndeterminate},
		{"500", answer(http.StatusInternalServerError), ociPathVerdictIndeterminate},
		{"503", answer(http.StatusServiceUnavailable), ociPathVerdictIndeterminate},
	}
	counts := map[ociPathVerdict]int{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := newOCIPathUpstream(t, tc.handler)
			p := freshOCIPath("classify")
			got, _ := probeVerdict(t.Context(), ociPathRepo(up.URL+p), up.URL+p)
			assert.Equal(t, verdictName(tc.want), verdictName(got))
			assert.Equal(t, 1, up.count(p+"/v2/"), "the probe asks <remote_url>/v2/")
			counts[got]++
		})
	}

	t.Run("connection refused", func(t *testing.T) {
		closed := httptest.NewServer(http.NotFoundHandler())
		closed.Close()
		got, probe := probeVerdict(t.Context(), ociPathRepo(closed.URL+"/p"), closed.URL+"/p")
		require.Error(t, probe.err)
		assert.Equal(t, "indeterminate", verdictName(got))
		counts[got]++
	})

	t.Run("no answer", func(t *testing.T) {
		release := make(chan struct{})
		up := newOCIPathUpstream(t, func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		})
		defer close(release)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		got, probe := probeVerdict(ctx, ociPathRepo(up.URL+"/p"), up.URL+"/p")
		require.Error(t, probe.err)
		assert.Equal(t, "indeterminate", verdictName(got))
		counts[got]++
	})

	assert.Equal(t, 6, counts[ociPathVerdictFront], "path in front of the API")
	assert.Equal(t, 6, counts[ociPathVerdictPrefix], "path as the start of the image name")
	assert.Equal(t, 5, counts[ociPathVerdictIndeterminate], "indeterminate")
	assert.Equal(t, "indeterminate", verdictName(classifyOCIPathProbe(0, nil, errors.New("tls: bad certificate"))))
}

// The probe presents the proxy's Basic credential to remote_url's host.
func TestOCIPathProbe_CarriesProxyBasic(t *testing.T) {
	useUnguardedOCIPathClient(t)
	up := newOCIPathUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "puller" || pass != "probe-secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	})
	p := freshOCIPath("basic")
	got, probe := probeVerdict(t.Context(), withOCIPathCredentials(ociPathRepo(up.URL+p)), up.URL+p)
	require.NoError(t, probe.err)
	assert.Equal(t, http.StatusOK, probe.status, "the registry accepted the proxy's credential")
	assert.Equal(t, "front", verdictName(got))
}

// Following a redirect, the probe keeps the credential only on remote_url's
// own host and port, and never over http when remote_url is https; once it is
// dropped it never comes back.
func TestOCIPathProbe_CredentialsStayOnRemoteHost(t *testing.T) {
	tests := []struct {
		name          string
		targets       []string
		authenticated []bool
	}{
		{"same host", []string{"https://registry.example/p/q/v2/next"}, []bool{true}},
		{"subdomain", []string{"https://sub.registry.example/v2/"}, []bool{false}},
		{"other port", []string{"https://registry.example:8443/v2/"}, []bool{false}},
		{"https to http", []string{"http://registry.example/p/q/v2/"}, []bool{false}},
		{"back after a port change", []string{"https://registry.example:8443/v2/", "https://registry.example/p/q/v2/"}, []bool{false, false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			useOCIPathClient(t, &http.Client{CheckRedirect: redirectPolicy, Transport: tokenRedirectTransport(func(req *http.Request) (*http.Response, error) {
				_, _, hasAuth := req.BasicAuth()
				want := true
				if calls > 0 {
					want = tt.authenticated[calls-1]
				}
				assert.Equal(t, want, hasAuth, "hop %d (%s)", calls, req.URL.Host)
				res := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Docker-Distribution-Api-Version": []string{"registry/2.0"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}
				if calls < len(tt.targets) {
					res.StatusCode = http.StatusFound
					res.Header = http.Header{"Location": []string{tt.targets[calls]}}
				}
				calls++
				return res, nil
			})})
			remote := "https://registry.example/p/q"
			got, probe := probeVerdict(t.Context(), withOCIPathCredentials(ociPathRepo(remote)), remote)
			require.NoError(t, probe.err)
			assert.Equal(t, "front", verdictName(got))
			assert.Equal(t, len(tt.targets)+1, calls)
		})
	}
}

// Google Artifact Registry answers <host>/<project>/<repo>/v2/ with a redirect
// to a web page on another host. That is the image-name layout, and the page's
// host sees the probe alone, without the proxy's credential.
func TestOCIPathProbe_GARShape(t *testing.T) {
	useUnguardedOCIPathClient(t)
	page := newOCIPathUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>Artifact Registry</html>"))
	})
	p := freshOCIPath("gar")
	gar := newOCIPathUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == p+"/v2/" {
			http.Redirect(w, r, page.URL+"/landing", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	repo := withOCIPathCredentials(ociPathRepo(gar.URL + p))

	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))
	assert.Equal(t, 1, page.total(), "the page's host sees the probe once")
	assert.Empty(t, page.lastHeader().Get("Authorization"), "and without the proxy's credential")
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))
	assert.Equal(t, 1, gar.count(p+"/v2/"), "the result is remembered")
}

// A same-host redirect from http to https that ends at a registry is the
// path-in-front layout, as today.
func TestOCIPathProbe_FollowsSameHostRedirectToRegistry(t *testing.T) {
	var mu sync.Mutex
	var hops []string
	useOCIPathClient(t, &http.Client{CheckRedirect: redirectPolicy, Transport: tokenRedirectTransport(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		hops = append(hops, req.URL.String())
		mu.Unlock()
		if req.URL.Scheme == "http" {
			return &http.Response{StatusCode: http.StatusMovedPermanently, Header: http.Header{"Location": []string{"https://registry.example" + req.URL.Path}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{
			"Docker-Distribution-Api-Version": []string{"registry/2.0"},
			"Www-Authenticate":                []string{`Bearer realm="https://registry.example/token"`},
		}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})})
	p := freshOCIPath("sub")
	repo := ociPathRepo("http://registry.example" + p)
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"http://registry.example" + p + "/v2/", "https://registry.example" + p + "/v2/"}, hops,
		"one probe that follows the redirect, and the result is remembered")
}

// A redirect the SSRF guard refuses leaves the layout undecided: that request
// goes out as today, and nothing is remembered.
func TestOCIPathProbe_GuardRejectedRedirectIsIndeterminate(t *testing.T) {
	internal := newOCIPathUpstream(t, answer(http.StatusOK, "Docker-Distribution-API-Version", "registry/2.0"))
	p := freshOCIPath("guard")
	up := newOCIPathUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/v2/", http.StatusFound)
	})
	// The production client dials through the guard. Only the upstream itself,
	// a loopback test server, is dialed directly.
	upstreamAddr := strings.TrimPrefix(up.URL, "http://")
	guarded := &net.Dialer{Timeout: time.Second, Control: netguard.DialControl}
	direct := &net.Dialer{Timeout: time.Second}
	client := newUpstreamClient()
	client.Transport = &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == upstreamAddr {
			return direct.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}}
	useOCIPathClient(t, client)

	repo := ociPathRepo(up.URL + p)
	got, probe := probeVerdict(t.Context(), repo, up.URL+p)
	require.Error(t, probe.err)
	assert.Contains(t, probe.err.Error(), "blocked")
	assert.Equal(t, "indeterminate", verdictName(got))
	assert.Equal(t, 0, internal.total(), "the guard stopped the redirect")

	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	ociPaths.mu.Lock()
	_, remembered := ociPaths.modes[mustOCIPathKey(t, up.URL+p)]
	ociPaths.mu.Unlock()
	assert.False(t, remembered)
}

// More redirects than the proxy follows leave the layout undecided.
func TestOCIPathProbe_TooManyRedirectsIsIndeterminate(t *testing.T) {
	calls := 0
	useOCIPathClient(t, &http.Client{CheckRedirect: redirectPolicy, Transport: tokenRedirectTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"/loop/" + fmt.Sprint(calls)}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})})
	remote := "https://registry.example" + freshOCIPath("loop")
	got, probe := probeVerdict(t.Context(), ociPathRepo(remote), remote)
	require.Error(t, probe.err)
	assert.Equal(t, "indeterminate", verdictName(got))
	assert.Equal(t, proxyMaxRedirects, calls, "the proxy's own redirect limit applies")
}

func mustOCIPathKey(t *testing.T, remote string) string {
	t.Helper()
	key, ok := pathModeKey(remote)
	require.True(t, ok, remote)
	return key
}

// Concurrent requests share one probe, and a later batch none.
func TestOCIPathMode_OneProbeForConcurrentRequests(t *testing.T) {
	useUnguardedOCIPathClient(t)
	p := freshOCIPath("concurrent")
	up := newOCIPathUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond) // keep the probe in flight while the others arrive
		http.NotFound(w, r)
	})
	repo := ociPathRepo(up.URL + p)
	for batch := range 2 {
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if got := ResolveOCIPathMode(context.Background(), repo); got != OCIPathPrefixProvisional {
					t.Errorf("batch %d: mode %v", batch, got)
				}
			})
		}
		wg.Wait()
		assert.Equal(t, 1, up.count(p+"/v2/"), "batch %d: one probe in all", batch)
	}
}

// The credential, in proxy_config or in remote_url's userinfo, is not part of
// what the layout is remembered under.
func TestOCIPathMode_CredentialChangeKeepsMode(t *testing.T) {
	useUnguardedOCIPathClient(t)
	p := freshOCIPath("creds")
	up := newOCIPathUpstream(t, answer(http.StatusNotFound))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+p)))

	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), withOCIPathCredentials(ociPathRepo(up.URL+p))))
	withUser := strings.Replace(up.URL, "http://", "http://someone:other-secret@", 1) + p
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), ociPathRepo(withUser)))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+p+"/")))
	assert.Equal(t, 1, up.count(p+"/v2/"), "no new probe")
}

// A different host or path is a different remote_url: the next request probes
// it, without a restart.
func TestOCIPathMode_RemoteURLChangeProbesAgain(t *testing.T) {
	useUnguardedOCIPathClient(t)
	p := freshOCIPath("change")
	up := newOCIPathUpstream(t, answer(http.StatusNotFound))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+p)))

	other := freshOCIPath("change")
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+other)))
	assert.Equal(t, 1, up.count(other+"/v2/"), "a new path is probed")

	moved := newOCIPathUpstream(t, answer(http.StatusOK, "Docker-Distribution-API-Version", "registry/2.0"))
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), ociPathRepo(moved.URL+p)))
	assert.Equal(t, 1, moved.count(p+"/v2/"), "a new host is probed")
	assert.Equal(t, 1, up.count(p+"/v2/"))
}

// Past the cap, the layout is still detected, just not remembered.
func TestOCIPathMode_PastCapStillDetects(t *testing.T) {
	useUnguardedOCIPathClient(t)
	// A memory full of remembered layouts, with no undecided entry to prune.
	ociPaths.mu.Lock()
	prevModes, prevUntil := ociPaths.modes, ociPaths.until
	ociPaths.modes, ociPaths.until = map[string]*ociPathEntry{}, map[string]time.Time{}
	for i := range maxOCIPathModes {
		ociPaths.modes[fmt.Sprintf("http://filler.invalid/%d", i)] = &ociPathEntry{mode: OCIPathFront}
	}
	ociPaths.mu.Unlock()
	t.Cleanup(func() {
		ociPaths.mu.Lock()
		defer ociPaths.mu.Unlock()
		ociPaths.modes, ociPaths.until = prevModes, prevUntil
	})

	p := freshOCIPath("cap")
	up := newOCIPathUpstream(t, answer(http.StatusNotFound))
	repo := ociPathRepo(up.URL + p)
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))
	assert.Equal(t, 2, up.count(p+"/v2/"), "past the cap nothing is remembered")
}

// An undecided probe is not repeated for 30 seconds: in between, requests go
// out as today without probing.
func TestOCIPathMode_IndeterminateBacksOff(t *testing.T) {
	useUnguardedOCIPathClient(t)
	var mu sync.Mutex
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	prev := ociPathNow
	ociPathNow = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	t.Cleanup(func() { ociPathNow = prev })
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	p := freshOCIPath("backoff")
	up := newOCIPathUpstream(t, answer(http.StatusServiceUnavailable))
	repo := ociPathRepo(up.URL + p)
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	require.Equal(t, 1, up.count(p+"/v2/"))

	advance(5 * time.Second)
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	require.Equal(t, 1, up.count(p+"/v2/"), "no probe at 5 s")

	advance(26 * time.Second)
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	require.Equal(t, 2, up.count(p+"/v2/"), "another probe at 31 s")
}

// A probe that does not answer is cut at its own limit, and the request that
// waits for it waits no longer than that.
func TestOCIPathMode_SlowProbeIsCut(t *testing.T) {
	useUnguardedOCIPathClient(t)
	prev := ociPathProbeTimeout
	ociPathProbeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { ociPathProbeTimeout = prev })

	cut := make(chan struct{})
	p := freshOCIPath("slow")
	up := newOCIPathUpstream(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(cut)
	})
	start := time.Now()
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+p)))
	assert.Less(t, time.Since(start), 5*time.Second, "the request does not wait past the probe's limit")
	select {
	case <-cut:
	case <-time.After(5 * time.Second):
		t.Fatal("the probe was not cut")
	}
}

// The image-name layout's own bound while it is provisional: 5 s, which a
// test lowers and restores.
func TestOCIPathPrefixAttemptTimeout_Default(t *testing.T) {
	assert.Equal(t, 5*time.Second, OCIPathPrefixAttemptTimeout())
	restore := SetOCIPathPrefixAttemptTimeoutForTest(200 * time.Millisecond)
	assert.Equal(t, 200*time.Millisecond, OCIPathPrefixAttemptTimeout())
	restore()
	assert.Equal(t, 5*time.Second, OCIPathPrefixAttemptTimeout())
}

// BoundAnswer cancels the attempt's context when no answer came in time, and
// only then: once answered, the context lives until it is released, however
// long the body takes.
func TestBoundAnswer(t *testing.T) {
	t.Run("no answer in time", func(t *testing.T) {
		actx, answered, release := BoundAnswer(t.Context(), 20*time.Millisecond)
		defer release()
		select {
		case <-actx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the bound did not cancel the attempt")
		}
		assert.True(t, answered(), "it ran out")
		assert.NoError(t, t.Context().Err(), "the request's own context is untouched")
	})
	t.Run("answered in time", func(t *testing.T) {
		actx, answered, release := BoundAnswer(t.Context(), 50*time.Millisecond)
		assert.False(t, answered())
		time.Sleep(150 * time.Millisecond)
		assert.NoError(t, actx.Err(), "the body is not cut by the bound")
		release()
		assert.Error(t, actx.Err(), "released once the body is done with")
	})
	t.Run("no bound", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		actx, answered, release := BoundAnswer(ctx, 0)
		time.Sleep(20 * time.Millisecond)
		assert.False(t, answered())
		release()
		assert.NoError(t, actx.Err(), "release leaves the caller's context alone")
		cancel()
		assert.Error(t, actx.Err(), "and it is the caller's context")
	})
}

func TestOCIPathMode_Limits(t *testing.T) {
	assert.Equal(t, 10*time.Second, ociPathProbeTimeout)
	assert.Equal(t, 30*time.Second, ociPathRetryAfter)
	assert.Equal(t, 4096, maxOCIPathModes)
}

// remote_url values that never start a detection: no path, a dot segment in
// any spelling, a query or a fragment. They go out as today, without a probe.
func TestOCIPathMode_ExcludedRemoteURLsNeverProbe(t *testing.T) {
	useUnguardedOCIPathClient(t)
	up := newOCIPathUpstream(t, answer(http.StatusNotFound))
	for _, suffix := range []string{
		"", "/", "/a/../x", "/%2e%2e/x", "/%2E%2E/x", "/a/%252e%252e/x", "/a/./x", "/a//x",
		"/x?x=1", "/x?", "/x#f",
	} {
		repo := ociPathRepo(up.URL + suffix)
		_, ok := OCIPathPrefix(repo)
		assert.False(t, ok, suffix)
		assert.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo), suffix)
	}
	hosted := ociPathRepo(up.URL + "/x")
	hosted.Type = domain.TypeHosted
	maven := ociPathRepo(up.URL + "/x")
	maven.Format = domain.FormatMaven2
	for _, repo := range []*domain.Repository{hosted, maven, nil} {
		_, ok := OCIPathPrefix(repo)
		assert.False(t, ok)
		assert.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), repo))
	}
	assert.Zero(t, up.total(), "no request at all")
}

func TestOCIPathPrefix(t *testing.T) {
	for remote, want := range map[string]string{
		"https://europe-docker.pkg.dev/project/repo":      "project/repo",
		"https://europe-docker.pkg.dev/project/repo/":     "project/repo",
		"https://u:p@registry.example:8443/a/b":           "a/b",
		"http://registry.example/with%20space/r":          "with%20space/r",
		"https://registry.example/artifactory/api/docker": "artifactory/api/docker",
	} {
		got, ok := OCIPathPrefix(ociPathRepo(remote))
		assert.True(t, ok, remote)
		assert.Equal(t, want, got, remote)
	}
	oci := ociPathRepo("https://registry.example/p")
	oci.Format = domain.FormatOCI
	_, ok := OCIPathPrefix(oci)
	assert.True(t, ok, "oci repositories too")
}

// The probe is built from nothing: no header of the client's request, no
// Bearer flow, its body always closed, and a context of its own.
func TestOCIPathProbe_Hygiene(t *testing.T) {
	useUnguardedOCIPathClient(t)

	t.Run("headers", func(t *testing.T) {
		p := freshOCIPath("hygiene")
		up := newOCIPathUpstream(t, answer(http.StatusNotFound))
		require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(clientRequestContext(t), ociPathRepo(up.URL+p)))
		h := up.lastHeader()
		assert.Equal(t, "Nexspence/1.0 (proxy)", h.Get("User-Agent"))
		for _, name := range []string{"Authorization", "Accept", "X-Forwarded-For", "Cookie"} {
			assert.Empty(t, h.Get(name), name)
		}
	})

	t.Run("no Bearer flow", func(t *testing.T) {
		p := freshOCIPath("bearer")
		var up *ociPathUpstream
		up = newOCIPathUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+up.URL+`/token",service="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
		})
		require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+p)))
		assert.Zero(t, up.count("/token"), "the realm is never asked")
	})

	t.Run("body closed", func(t *testing.T) {
		prevLimit := upstreamInflight.limit
		upstreamInflight.configure(1)
		t.Cleanup(func() { upstreamInflight.configure(prevLimit) })
		useOCIPathClient(t, &http.Client{
			CheckRedirect: redirectPolicy,
			Transport:     inflightLimitedTransport{Transport: http.DefaultTransport, registry: &upstreamInflight},
		})
		p := freshOCIPath("large")
		up := newOCIPathUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			chunk := strings.Repeat("x", 64<<10)
			for range 64 {
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
			}
		})
		require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), ociPathRepo(up.URL+p)))

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, up.URL+"/other", nil)
		require.NoError(t, err)
		resp, err := UpstreamClient.Do(req)
		require.NoError(t, err, "the probe released its permit for the host")
		_ = resp.Body.Close()
	})

	t.Run("client cancellation", func(t *testing.T) {
		p := freshOCIPath("cancel")
		entered := make(chan struct{})
		release := make(chan struct{})
		finished := make(chan error, 1)
		up := newOCIPathUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			<-release
			finished <- r.Context().Err()
			http.NotFound(w, r)
		})
		repo := ociPathRepo(up.URL + p)
		ctx, cancel := context.WithCancel(clientRequestContext(t))
		got := make(chan OCIPathMode, 1)
		go func() { got <- ResolveOCIPathMode(ctx, repo) }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			close(release)
			cancel()
			t.Fatal("no probe was made")
		}
		cancel()
		select {
		case mode := <-got:
			assert.Equal(t, OCIPathFront, mode, "a canceled request goes on as today")
		case <-time.After(5 * time.Second):
			t.Fatal("the canceled request kept waiting for the probe")
		}
		close(release)
		require.NoError(t, <-finished, "the probe was not canceled with the client")
		require.Eventually(t, func() bool {
			ociPaths.mu.Lock()
			defer ociPaths.mu.Unlock()
			return ociPaths.modes[mustOCIPathKey(t, up.URL+p)] != nil
		}, 5*time.Second, 10*time.Millisecond, "the probe's result is remembered")
		require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))
		assert.Equal(t, 1, up.count(p+"/v2/"))
	})
}

// clientRequestContext is the context of a client request carrying its own
// credentials and headers: none of it may reach the probe.
func clientRequestContext(t *testing.T) context.Context {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v2/img/manifests/1", nil)
	req.Header.Set("Authorization", "Basic Y2xpZW50OmNsaWVudC1zZWNyZXQ=")
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	return req.Context()
}

// A provisional prefix layout is confirmed or settled on the path-in-front
// layout once, and only from provisional.
func TestOCIPathMode_Transitions(t *testing.T) {
	useUnguardedOCIPathClient(t)
	up := newOCIPathUpstream(t, answer(http.StatusNotFound))

	confirmed := ociPathRepo(up.URL + freshOCIPath("confirm"))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), confirmed))
	ConfirmOCIPathPrefix(t.Context(), confirmed)
	require.Equal(t, OCIPathPrefixConfirmed, ResolveOCIPathMode(t.Context(), confirmed))
	SettleOCIPathFront(t.Context(), confirmed)
	require.Equal(t, OCIPathPrefixConfirmed, ResolveOCIPathMode(t.Context(), confirmed), "a confirmed layout stays")

	settled := ociPathRepo(up.URL + freshOCIPath("settle"))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), settled))
	SettleOCIPathFront(t.Context(), settled)
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), settled))
	ConfirmOCIPathPrefix(t.Context(), settled)
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), settled), "a settled layout stays")

	unknown := ociPathRepo(up.URL + freshOCIPath("unknown"))
	ConfirmOCIPathPrefix(t.Context(), unknown)
	SettleOCIPathFront(t.Context(), unknown)
	NoteOCIPathRetry(t.Context(), unknown)
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), unknown), "nothing was recorded for a remote_url never probed")

	assert.True(t, OCIPathPrefixProvisional.Prefixed())
	assert.True(t, OCIPathPrefixConfirmed.Prefixed())
	assert.False(t, OCIPathFront.Prefixed())
}

// observeOCIPathLog routes repoproxy's log lines, from Info up, into an
// in-memory sink for the duration of the test.
func observeOCIPathLog(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.InfoLevel)
	SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { SetLogger(nil) })
	return logs
}

// What the detection logs names the repository, scheme, host, path, layout,
// status and final host, and nothing else: no userinfo, password, query,
// Location or raw *url.Error.
func TestOCIPathLog_NoSecrets(t *testing.T) {
	useUnguardedOCIPathClient(t)
	logs := observeOCIPathLog(t)

	p := freshOCIPath("logs")
	page := newOCIPathUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	})
	up := newOCIPathUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, page.URL+"/signin?continue=query-secret", http.StatusFound)
	})
	withUserinfo := strings.Replace(up.URL, "http://", "http://userinfo-user:userinfo-secret@", 1) + p
	repo := withOCIPathCredentials(ociPathRepo(withUserinfo))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), repo))
	NoteOCIPathRetry(t.Context(), repo)
	NoteOCIPathRetry(t.Context(), repo)
	NoteOCIPathPrefixTimeout(t.Context(), repo)
	NoteOCIPathPrefixTimeout(t.Context(), repo)
	ConfirmOCIPathPrefix(t.Context(), repo)
	ConfirmOCIPathPrefix(t.Context(), repo)

	settle := withOCIPathCredentials(ociPathRepo(up.URL + freshOCIPath("logs")))
	require.Equal(t, OCIPathPrefixProvisional, ResolveOCIPathMode(t.Context(), settle))
	SettleOCIPathFront(t.Context(), settle)
	SettleOCIPathFront(t.Context(), settle)

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	down := strings.Replace(closed.URL, "http://", "http://userinfo-user:userinfo-secret@", 1) + freshOCIPath("logs")
	require.Equal(t, OCIPathFront, ResolveOCIPathMode(t.Context(), withOCIPathCredentials(ociPathRepo(down))))

	entries := logs.All()
	require.NotEmpty(t, entries)
	allowed := map[string]bool{"repository": true, "scheme": true, "host": true, "path": true, "mode": true, "status": true, "final_host": true, "error": true}
	perEvent := map[string]int{}
	pageHost := strings.TrimPrefix(page.URL, "http://")
	sawFinalHost := false
	for _, e := range entries {
		perEvent[e.Message+" "+fmt.Sprint(e.ContextMap()["path"])]++
		line := e.Message
		for k, v := range e.ContextMap() {
			assert.True(t, allowed[k], "unexpected field %q in %q", k, e.Message)
			line += " " + k + "=" + fmt.Sprint(v)
		}
		for _, secret := range []string{"userinfo-user", "userinfo-secret", "puller", "probe-secret", "query-secret", "?", "Location", "signin", `Get "`, "http://"} {
			assert.NotContains(t, line, secret, "log line: %s", line)
		}
		if e.ContextMap()["final_host"] == pageHost {
			sawFinalHost = true
		}
	}
	assert.True(t, sawFinalHost, "the final host of a redirected probe is named")
	for event, n := range perEvent {
		assert.Equal(t, 1, n, "one line per remote_url and event: %s", event)
	}
	levels := map[zapcore.Level]int{}
	for _, e := range entries {
		levels[e.Level]++
	}
	assert.Equal(t, 1, levels[zapcore.WarnLevel], "the undecided probe warns")
	// Result, retry, timeout and confirmation for the first remote; result
	// and settle for the second.
	assert.Equal(t, 6, levels[zapcore.InfoLevel])

	// The retry is the image-name layout's, after today's request.
	assert.Equal(t, 1, logs.FilterMessage("oci remote_url path: today's request did not serve, trying the path as the start of the image name").Len())
	assert.Zero(t, logs.FilterMessageSnippet("with the path in front").Len(), "today's request goes first now")
	timeouts := logs.FilterMessageSnippet("no answer in time")
	require.Equal(t, 1, timeouts.Len(), "the bound running out is logged once per remote_url")
	assert.Equal(t, OCIPathPrefixProvisional.String(), timeouts.All()[0].ContextMap()["mode"], "and changes no layout")
}

func TestOCIPathResponse_Shapes(t *testing.T) {
	jsonHeader := http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}
	assert.True(t, RegistryShaped(http.StatusNotFound, jsonHeader, []byte(`{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)))
	assert.True(t, RegistryShaped(http.StatusNotFound, http.Header{"Content-Type": []string{"application/vnd.oci.error+json"}}, []byte(`{"errors":[]}`)))
	assert.True(t, RegistryShaped(http.StatusUnauthorized, http.Header{"Www-Authenticate": []string{`Bearer realm="x"`}}, nil))
	assert.True(t, RegistryShaped(http.StatusUnauthorized, http.Header{"Www-Authenticate": []string{`Basic realm="x"`}}, nil))
	assert.False(t, RegistryShaped(http.StatusUnauthorized, http.Header{"Www-Authenticate": []string{`Negotiate`}}, nil))
	assert.False(t, RegistryShaped(http.StatusNotFound, jsonHeader, []byte(`{"message":"not found"}`)))
	assert.False(t, RegistryShaped(http.StatusNotFound, jsonHeader, []byte(`{"errors":"MANIFEST_UNKNOWN"}`)))
	assert.False(t, RegistryShaped(http.StatusNotFound, jsonHeader, []byte(`not json`)))
	assert.False(t, RegistryShaped(http.StatusNotFound, http.Header{"Content-Type": []string{"text/html"}}, []byte(`{"errors":[]}`)))
	assert.False(t, RegistryShaped(http.StatusNotFound, nil, []byte(`{"errors":[]}`)))

	assert.True(t, IsHTMLResponse(http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}))
	assert.True(t, IsHTMLResponse(http.Header{"Content-Type": []string{"Application/XHTML+XML"}}))
	assert.False(t, IsHTMLResponse(http.Header{"Content-Type": []string{"application/json"}}))
	assert.False(t, IsHTMLResponse(http.Header{}))
}

func TestOCIPathResponse_Hold(t *testing.T) {
	closed := false
	body := &closeRecorder{Reader: strings.NewReader("0123456789"), closed: &closed}
	resp := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Length": []string{"10"}}, ContentLength: 10, Body: body}
	held := HoldUpstreamResponse(resp, 4)
	assert.Equal(t, "0123", string(held))
	assert.True(t, closed, "the upstream body is closed")
	again, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "0123", string(again), "the response reads from memory")
	assert.Equal(t, int64(4), resp.ContentLength)
	assert.Equal(t, "4", resp.Header.Get("Content-Length"))
	require.NoError(t, resp.Body.Close())

	whole := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(strings.NewReader("ok"))}
	assert.Equal(t, "ok", string(HoldUpstreamResponse(whole, 1<<20)))
	assert.Empty(t, whole.Header.Get("Content-Length"))
	assert.Nil(t, HoldUpstreamResponse(nil, 10))
}

type closeRecorder struct {
	io.Reader
	closed *bool
}

func (c *closeRecorder) Close() error {
	*c.closed = true
	return nil
}

func TestRootURL_OCIPath(t *testing.T) {
	for remote, want := range map[string]string{
		"https://europe-docker.pkg.dev/project/repo": "https://europe-docker.pkg.dev",
		"https://u:p@registry.example:8443/a/b/":     "https://u:p@registry.example:8443",
		"http://registry.example":                    "http://registry.example",
	} {
		got, err := RootURL(remote)
		require.NoError(t, err, remote)
		assert.Equal(t, want, got, remote)
	}
	_, err := RootURL("/no/host")
	assert.Error(t, err)
	_, err = RootURL("://bad")
	assert.Error(t, err)

	key, ok := pathModeKey("HTTPS://u:p@Registry.Example:443/P/Q/")
	require.True(t, ok)
	assert.Equal(t, "https://registry.example/P/Q", key, "no userinfo, default port dropped, host lowercased")
}
