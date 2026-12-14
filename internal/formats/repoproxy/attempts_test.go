package repoproxy_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A cache miss can be asked of the upstream in more than one way: an OCI proxy
// whose remote_url path may be the start of the image name asks, while that
// layout is unconfirmed, for <remote_url>/v2/<name>/... — today's request —
// first and, only when that is not served, for <host>/v2/<path>/<name>/...
// These tests pin how ServeOptions.Attempts picks the answer.

const attemptLayer = "layer bytes served by the upstream"

var attemptDigest = "sha256:" + strings.Repeat("ab", 32)

// attemptUpstream answers each path with its own handler and records every
// request as "path" (with "?query" when there is one) and its Authorization.
type attemptUpstream struct {
	*httptest.Server
	mu     sync.Mutex
	seen   []string
	auth   []string
	routes map[string]http.HandlerFunc
}

func newAttemptUpstream(t *testing.T, routes map[string]http.HandlerFunc) *attemptUpstream {
	t.Helper()
	up := &attemptUpstream{routes: routes}
	up.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := r.URL.Path
		if r.URL.RawQuery != "" {
			entry += "?" + r.URL.RawQuery
		}
		up.mu.Lock()
		up.seen = append(up.seen, entry)
		up.auth = append(up.auth, r.Header.Get("Authorization"))
		handler := up.routes[r.URL.Path]
		up.mu.Unlock()
		if handler == nil {
			http.NotFound(w, r)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(up.Close)
	return up
}

func (up *attemptUpstream) requests() []string {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]string(nil), up.seen...)
}

func (up *attemptUpstream) authorizations() []string {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]string(nil), up.auth...)
}

func registryMiss(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, body)
	}
}

func htmlPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, "<html><body>Sign in</body></html>")
}

func layer(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = fmt.Fprint(w, attemptLayer)
}

const blobUnknown = `{"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown to registry"}]}`

func attemptRepo(remote string) *domain.Repository {
	repo := proxyRepo("attempts", remote)
	repo.Format = domain.FormatDocker
	return repo
}

// provisional is the pair of attempts of an unconfirmed prefix layout:
// today's request under remote_url, then the image-name layout under
// prefixBase, with its own answer timeout.
func provisional(prefixBase string, calls *atomic.Int32) func(context.Context) []repoproxy.UpstreamAttempt {
	return func(context.Context) []repoproxy.UpstreamAttempt {
		if calls != nil {
			calls.Add(1)
		}
		return []repoproxy.UpstreamAttempt{
			{Path: "/v2/img/blobs/" + attemptDigest, RejectHTML: true},
			{
				Base: prefixBase, Path: "/v2/rp/img/blobs/" + attemptDigest, RejectHTML: true,
				AnswerTimeout: repoproxy.OCIPathPrefixAttemptTimeout(),
			},
		}
	}
}

func attemptPaths() (prefix, today string) {
	return "/v2/rp/img/blobs/" + attemptDigest, "/rp/v2/img/blobs/" + attemptDigest
}

// serveAttempt serves one blob GET through ServeGETWithOptions. groupMember
// marks the request as a group's walk over its members.
func serveAttempt(t *testing.T, d formats.Deps, repo *domain.Repository, opts repoproxy.ServeOptions, groupMember bool, headers ...string) (*httptest.ResponseRecorder, *gin.Context) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/v2/img/blobs/"+attemptDigest, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		c.Request.Header.Set(headers[i], headers[i+1])
	}
	if groupMember {
		c.Set(formats.GroupMemberKey, true)
	}
	err := repoproxy.ServeGETWithOptions(c, d, repo, "/blobs/img/"+attemptDigest, "/v2/img/blobs/"+attemptDigest,
		base.Coords{Name: "img", Version: attemptDigest}, "application/octet-stream", 0, opts)
	require.NoError(t, err)
	return w, c
}

func cachedAttempt(t *testing.T, d formats.Deps, repo *domain.Repository) *domain.Asset {
	t.Helper()
	asset, _ := d.Assets.GetByPath(context.Background(), repo.Name, "/blobs/img/"+attemptDigest)
	return asset
}

func TestFetchUpstreamOnceAt_JoinsUnderBase(t *testing.T) {
	useUnguardedUpstream(t)
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{
		"/v2/p/q/n/manifests/1": layer,
		"/p/q/v2/n/manifests/1": layer,
	})
	repo := attemptRepo(up.URL + "/p/q")
	repo.ProxyConfig["remote_username"] = "puller"
	repo.ProxyConfig["remote_password"] = "attempt-secret"
	root, err := repoproxy.RootURL(up.URL + "/p/q")
	require.NoError(t, err)

	resp, err := repoproxy.FetchUpstreamOnceAt(t.Context(), repo, root, "/v2/p/q/n/manifests/1", "a=b", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	resp, err = repoproxy.FetchUpstreamOnceAt(t.Context(), repo, "", "/v2/n/manifests/1", "", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	resp, err = repoproxy.FetchUpstreamOnce(t.Context(), repo, "/v2/n/manifests/1", "", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()

	resp, err = repoproxy.FetchUpstreamOnceAt(t.Context(), repo, root, "/v2/p/q/%2e%2e/other/manifests/1", "", nil)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err, "an encoded dot segment never leaves")

	assert.Equal(t, []string{"/v2/p/q/n/manifests/1?a=b", "/p/q/v2/n/manifests/1", "/p/q/v2/n/manifests/1"}, up.requests(),
		"under the host root, and an empty base is remote_url, as FetchUpstreamOnce")
	for i, auth := range up.authorizations() {
		assert.True(t, strings.HasPrefix(auth, "Basic "), "request %d carries the proxy's credential: same host", i)
	}
}

// Today's request serves the blob: the image-name layout is never asked, and
// the cache keeps it under the client's name (CA19).
func TestServeGET_Attempts_TodayServesFirst(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{prefix: registryMiss(blobUnknown), today: layer})
	repo := attemptRepo(up.URL + "/rp")
	d := makeDeps(repo)
	var calls atomic.Int32

	w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, &calls)}, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, attemptLayer, w.Body.String())
	assert.Equal(t, []string{today}, up.requests(), "one request: the image-name layout never goes out")
	require.NotNil(t, cachedAttempt(t, d, repo), "today's answer is cached")

	w, _ = serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, &calls)}, false)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, attemptLayer, w.Body.String())
	assert.Len(t, up.requests(), 1, "a cache hit asks nothing upstream")
	assert.Equal(t, int32(1), calls.Load(), "the attempts are only worked out on a cache miss")
}

// An HTML page is never a blob: today's page is passed over, and the
// image-name layout serves the layer.
func TestServeGET_Attempts_PrefixHTMLIsNotServed(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{today: htmlPage, prefix: layer})
	repo := attemptRepo(up.URL + "/rp")
	d := makeDeps(repo)

	w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, attemptLayer, w.Body.String())
	asset := cachedAttempt(t, d, repo)
	require.NotNil(t, asset)
	assert.Equal(t, int64(len(attemptLayer)), asset.SizeBytes, "the layer is cached, not the page")
	assert.Equal(t, []string{today, prefix}, up.requests())
}

// Today's request ends at a web page and the image-name layout answers like a
// registry (BLOB_UNKNOWN): the registry's answer reaches the client, and
// nothing is cached (CA21).
func TestServeGET_Attempts_RegistryAnswerBeatsHTML(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{prefix: registryMiss(blobUnknown), today: htmlPage})
	repo := attemptRepo(up.URL + "/rp")

	for _, member := range []bool{false, true} {
		t.Run(fmt.Sprintf("group member %v", member), func(t *testing.T) {
			d := makeDeps(repo)
			w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, member)
			require.Equal(t, http.StatusNotFound, w.Code)
			assert.Equal(t, blobUnknown, w.Body.String())
			assert.Contains(t, w.Header().Get("Content-Type"), "application/json")
			assert.Nil(t, cachedAttempt(t, d, repo), "no HTML is cached as a layer")
		})
	}
	assert.Equal(t, []string{today, prefix, today, prefix}, up.requests(), "today's request first, every time")
}

// Neither layout serves the request, and both answer alike: the client gets
// today's answer, as without the image-name layout. Today's request goes out
// first, so this is the first attempt winning a tie, not the last.
func TestServeGET_Attempts_NeitherServesTodayWins(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	const todayMiss = `{"errors":[{"code":"BLOB_UNKNOWN","message":"today"}]}`
	cases := map[string]struct {
		prefix, today http.HandlerFunc
		status        int
		body          string
	}{
		"both registry misses": {registryMiss(blobUnknown), registryMiss(todayMiss), http.StatusNotFound, todayMiss},
		"neither a registry": {
			func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "nope", http.StatusNotFound) },
			func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "forbidden", http.StatusForbidden) },
			http.StatusForbidden, "forbidden\n",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			up := newAttemptUpstream(t, map[string]http.HandlerFunc{prefix: tc.prefix, today: tc.today})
			repo := attemptRepo(up.URL + "/rp")
			w, _ := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false)
			assert.Equal(t, tc.status, w.Code)
			assert.Equal(t, tc.body, w.Body.String())
			assert.Equal(t, []string{today, prefix}, up.requests())
		})
	}
}

// A 200 that is an HTML page, with no registry answer to prefer, is an
// upstream failure: 502, or a miss inside a group. Nothing is cached.
func TestServeGET_Attempts_HTMLOnlyIsBadGateway(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{prefix: htmlPage, today: htmlPage})
	repo := attemptRepo(up.URL + "/rp")
	single := func(context.Context) []repoproxy.UpstreamAttempt {
		return []repoproxy.UpstreamAttempt{{Base: up.URL, Path: "/v2/rp/img/blobs/" + attemptDigest, RejectHTML: true}}
	}
	for name, attempts := range map[string]func(context.Context) []repoproxy.UpstreamAttempt{
		"one attempt":  single,
		"two attempts": provisional(up.URL, nil),
	} {
		t.Run(name, func(t *testing.T) {
			d := makeDeps(repo)
			w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: attempts}, false)
			assert.Equal(t, http.StatusBadGateway, w.Code)
			assert.Contains(t, w.Body.String(), "upstream fetch failed")
			assert.NotContains(t, w.Body.String(), "Sign in")
			assert.Nil(t, cachedAttempt(t, d, repo))

			d = makeDeps(repo)
			_, c := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: attempts}, true)
			assert.Equal(t, http.StatusNotFound, c.Writer.Status(), "a member that could not answer is a miss")
			assert.Equal(t, http.StatusBadGateway, c.GetInt(formats.UpstreamFailureKey))
			assert.Nil(t, cachedAttempt(t, d, repo))
		})
	}
}

// A transport error is no registry answer: a registry answer beats it, and
// two of them leave today's, the first.
func TestServeGET_Attempts_TransportErrors(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	live := newAttemptUpstream(t, map[string]http.HandlerFunc{prefix: registryMiss(blobUnknown), today: registryMiss(`{"errors":[]}`)})
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	t.Run("image-name layout unreachable", func(t *testing.T) {
		repo := attemptRepo(live.URL + "/rp")
		w, _ := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(closed.URL, nil)}, false)
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, `{"errors":[]}`, w.Body.String(), "today's answer")
	})
	t.Run("today's request unreachable", func(t *testing.T) {
		repo := attemptRepo(closed.URL + "/rp")
		w, _ := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(live.URL, nil)}, false)
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, blobUnknown, w.Body.String(), "the registry answer")
	})
	t.Run("both unreachable", func(t *testing.T) {
		repo := attemptRepo(closed.URL + "/rp")
		w, _ := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(closed.URL, nil)}, false)
		assert.Equal(t, http.StatusBadGateway, w.Code)
		assert.Contains(t, w.Body.String(), "upstream fetch failed")
	})
}

// A failure of the image-name layout is reported without the remote_url's
// userinfo and without the raw *url.Error; today's request reports as today.
func TestServeGET_Attempts_PrefixFailureHidesUserinfo(t *testing.T) {
	useUnguardedUpstream(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	remote := strings.Replace(closed.URL, "http://", "http://attempt-user:attempt-secret@", 1) + "/rp"
	repo := attemptRepo(remote)
	root, err := repoproxy.RootURL(remote)
	require.NoError(t, err)

	disp := &stubDispatcher{}
	d := makeDeps(repo)
	d.Webhooks = disp
	w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: func(context.Context) []repoproxy.UpstreamAttempt {
		return []repoproxy.UpstreamAttempt{{Base: root, Path: "/v2/rp/img/blobs/" + attemptDigest, RejectHTML: true}}
	}}, false)
	require.Equal(t, http.StatusBadGateway, w.Code)
	for _, leak := range []string{"attempt-user", "attempt-secret", `Get \"`, "***"} {
		assert.NotContains(t, w.Body.String(), leak)
	}
	require.Len(t, disp.events, 1)
	assert.Equal(t, closed.URL+"/v2/rp/img/blobs/"+attemptDigest, disp.events[0].Asset["upstream"])
	assert.NotContains(t, fmt.Sprint(disp.events[0].Asset["error"]), "attempt-user")

	// Today's request keeps today's report.
	disp = &stubDispatcher{}
	d = makeDeps(repo)
	d.Webhooks = disp
	w, _ = serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: func(context.Context) []repoproxy.UpstreamAttempt {
		return []repoproxy.UpstreamAttempt{{Path: "/v2/img/blobs/" + attemptDigest}}
	}}, false)
	require.Equal(t, http.StatusBadGateway, w.Code)
	assert.Contains(t, w.Body.String(), `upstream fetch failed: Get \"`)
	require.Len(t, disp.events, 1)
	assert.Equal(t, remote+"/v2/img/blobs/"+attemptDigest, disp.events[0].Asset["upstream"])
}

// A 304 to the client's own validator serves the request, in either layout.
func TestServeGET_Attempts_NotModifiedServes(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	notModified := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) }
	t.Run("today's request", func(t *testing.T) {
		up := newAttemptUpstream(t, map[string]http.HandlerFunc{today: notModified, prefix: layer})
		repo := attemptRepo(up.URL + "/rp")
		_, c := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false, "If-None-Match", `"abc"`)
		assert.Equal(t, http.StatusNotModified, c.Writer.Status())
		assert.Equal(t, []string{today}, up.requests())
	})
	t.Run("image-name layout", func(t *testing.T) {
		up := newAttemptUpstream(t, map[string]http.HandlerFunc{today: registryMiss(blobUnknown), prefix: notModified})
		repo := attemptRepo(up.URL + "/rp")
		_, c := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false, "If-None-Match", `"abc"`)
		assert.Equal(t, http.StatusNotModified, c.Writer.Status())
		assert.Equal(t, []string{today, prefix}, up.requests())
	})
}

// Each attempt carries the credentials today's request carries, and runs its
// own Bearer flow: no token or Authorization passes from one to the other.
func TestServeGET_Attempts_CredentialsPerAttempt(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	var tokens atomic.Int32
	var up *attemptUpstream
	bearer := func(token string, serve http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+up.URL+`/token",service="registry",scope="`+token+`"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			serve(w, r)
		}
	}
	up = newAttemptUpstream(t, map[string]http.HandlerFunc{
		today:  bearer("today-scope", registryMiss(blobUnknown)),
		prefix: bearer("prefix-scope", layer),
		"/token": func(w http.ResponseWriter, r *http.Request) {
			tokens.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"token":%q}`, r.URL.Query().Get("scope"))
		},
	})
	repo := attemptRepo(up.URL + "/rp")
	repo.ProxyConfig["remote_username"] = "puller"
	repo.ProxyConfig["remote_password"] = "attempt-secret"

	w, _ := serveAttempt(t, makeDeps(repo), repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, int32(2), tokens.Load(), "one token per attempt")

	seen, auth := up.requests(), up.authorizations()
	require.Len(t, seen, 6)
	assert.Equal(t, []string{today, "/token?scope=today-scope&service=registry", today, prefix, "/token?scope=prefix-scope&service=registry", prefix}, seen)
	assert.True(t, strings.HasPrefix(auth[0], "Basic "), "today's request carries the proxy's credential")
	assert.Equal(t, "Bearer today-scope", auth[2])
	assert.True(t, strings.HasPrefix(auth[3], "Basic "), "the image-name layout starts from the proxy's credential, not the other token: same host")
	assert.Equal(t, "Bearer prefix-scope", auth[5])
}

// One attempt shaped like today's request — remote_url, today's path and its
// fallback — is exactly today's request: the same upstream requests and the
// same answer as ServeOptions without Attempts.
func TestServeGET_AttemptsNilIsToday(t *testing.T) {
	useUnguardedUpstream(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	cases := map[string]map[string]http.HandlerFunc{
		"served":             {"/rp/v2/img/blobs/" + attemptDigest: layer},
		"fallback served":    {"/rp/v2/library/img/blobs/" + attemptDigest: layer},
		"registry miss":      {"/rp/v2/img/blobs/" + attemptDigest: registryMiss(blobUnknown)},
		"HTML page":          {"/rp/v2/img/blobs/" + attemptDigest: htmlPage},
		"upstream error":     {"/rp/v2/img/blobs/" + attemptDigest: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }},
		"upstream down":      nil,
		"group member error": {"/rp/v2/img/blobs/" + attemptDigest: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusForbidden) }},
	}
	for name, routes := range cases {
		t.Run(name, func(t *testing.T) {
			type outcome struct {
				status  int
				body    string
				header  http.Header
				seen    []string
				auth    []string
				used    bool
				failure int
				cached  bool
			}
			run := func(withAttempts bool) outcome {
				remote := closed.URL + "/rp"
				var up *attemptUpstream
				if routes != nil {
					up = newAttemptUpstream(t, routes)
					remote = up.URL + "/rp"
				}
				repo := attemptRepo(remote)
				repo.ProxyConfig["remote_username"] = "puller"
				repo.ProxyConfig["remote_password"] = "attempt-secret"
				d := makeDeps(repo)
				var used bool
				opts := repoproxy.ServeOptions{
					FallbackUpstreamPath: "/v2/library/img/blobs/" + attemptDigest,
					OnFallbackUsed:       func() { used = true },
				}
				if withAttempts {
					opts = repoproxy.ServeOptions{Attempts: func(context.Context) []repoproxy.UpstreamAttempt {
						return []repoproxy.UpstreamAttempt{{
							Path:           "/v2/img/blobs/" + attemptDigest,
							FallbackPath:   "/v2/library/img/blobs/" + attemptDigest,
							OnFallbackUsed: func() { used = true },
						}}
					}}
				}
				w, c := serveAttempt(t, d, repo, opts, name == "group member error", "Accept", "application/octet-stream")
				h := w.Header().Clone()
				h.Del("Date")
				body := w.Body.String()
				if up != nil {
					body = strings.ReplaceAll(body, up.URL, "UPSTREAM")
				}
				o := outcome{status: c.Writer.Status(), body: body, header: h, used: used, failure: c.GetInt(formats.UpstreamFailureKey), cached: cachedAttempt(t, d, repo) != nil}
				if up != nil {
					o.seen, o.auth = up.requests(), up.authorizations()
				}
				return o
			}
			assert.Equal(t, run(false), run(true))
		})
	}
}
