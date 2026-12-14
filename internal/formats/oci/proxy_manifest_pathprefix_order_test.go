package oci_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// While the image-name layout is provisional, a manifest goes out first as
// today's request. Only when that does not serve does the image-name layout
// go out, once, within its own bound. A manifest served by today's request
// settles the path in front; one served by the image-name layout confirms
// it. When neither serves, a registry's answer beats one that is not, and
// between two alike today's stands — what the client got before.

// twoLayouts answers <prefix>/v2/ with 404 (so the layout is provisional),
// today's routes <prefix>/v2/<rest> with today, and the image-name layout's
// /v2/<prefix>/<rest> with prefixed. It records "probe", "today <rest>" and
// "prefix <rest>". /v2/img/manifests/1 at the host root serves the manifest:
// the proxy before it had a path.
type twoLayouts struct {
	*httptest.Server
	prefix          string
	today, prefixed http.HandlerFunc

	mu   sync.Mutex
	seen []string
}

func newTwoLayouts(t *testing.T, today, prefixed http.HandlerFunc) *twoLayouts {
	t.Helper()
	l := &twoLayouts{prefix: freshPath("/two") + "/repo", today: today, prefixed: prefixed}
	named := "/v2/" + strings.TrimPrefix(l.prefix, "/") + "/"
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == l.prefix+"/v2/":
			l.record("probe")
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, l.prefix+"/v2/"):
			l.record("today " + strings.TrimPrefix(r.URL.Path, l.prefix+"/v2/"))
			l.today(w, r)
		case strings.HasPrefix(r.URL.Path, named):
			l.record("prefix " + strings.TrimPrefix(r.URL.Path, named))
			l.prefixed(w, r)
		case r.URL.Path == "/v2/img/manifests/1":
			serveLayoutManifest(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *twoLayouts) record(entry string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, entry)
}

// taken returns what was asked since the last call.
func (l *twoLayouts) taken() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	got := l.seen
	l.seen = nil
	return got
}

func (l *twoLayouts) remote() string { return l.URL + l.prefix }

// serveLayoutManifest serves the manifest of "img" tags 1 and 2, and answers
// MANIFEST_UNKNOWN for anything else.
func serveLayoutManifest(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "img/manifests/1") || strings.HasSuffix(r.URL.Path, "img/manifests/2") ||
		strings.HasSuffix(r.URL.Path, "img/manifests/"+digest(pathPrefixManifest)) {
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		_, _ = w.Write([]byte(pathPrefixManifest))
		return
	}
	distributionMiss("manifest unknown")(w, r)
}

func distributionMiss(message string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":"MANIFEST_UNKNOWN","message":"` + message + `"}]}`))
	}
}

func plainStatusText(status int, text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, text, status) }
}

func notModifiedOr(serve http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-Modified-Since") != "" || r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		serve(w, r)
	}
}

func TestProxyManifest_PathPrefix_TodayFirst(t *testing.T) {
	t.Run("today's request serves: settled in front", func(t *testing.T) {
		logs := observeProxyInfo(t)
		l := newTwoLayouts(t, serveLayoutManifest, serveLayoutManifest)
		r, _ := setupWithDeps(pathProxyRepo(l.remote()))

		w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, []string{"probe", "today img/manifests/1"}, l.taken(), "the image-name layout is never asked")
		assert.Equal(t, 1, logs.FilterMessageSnippet("settled in front").Len())

		w = registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
		require.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, []string{"today missing/manifests/1"}, l.taken(), "settled: one request, today's")
	})
	t.Run("the image-name layout serves: confirmed", func(t *testing.T) {
		logs := observeProxyInfo(t)
		l := newTwoLayouts(t, plainStatusText(http.StatusNotFound, "404 page not found"), serveLayoutManifest)
		r, _ := setupWithDeps(pathProxyRepo(l.remote()))

		w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, []string{"probe", "today img/manifests/1", "prefix img/manifests/1"}, l.taken())
		assert.Equal(t, 1, logs.FilterMessageSnippet("confirmed").Len())
		assert.Equal(t, 1, logs.FilterMessageSnippet("today's request did not serve").Len())

		w = registryRequest(r, http.MethodGet, "/v2/img/manifests/2")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, []string{"prefix img/manifests/2"}, l.taken(), "confirmed: one request, the image-name layout's")
	})
	t.Run("neither serves: the registry's answer", func(t *testing.T) {
		l := newTwoLayouts(t, plainStatusText(http.StatusNotFound, "404 page not found"), distributionMiss("prefix"))
		r, _ := setupWithDeps(pathProxyRepo(l.remote()))

		w := registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
		require.Equal(t, http.StatusNotFound, w.Code)
		assert.Contains(t, w.Body.String(), `"message":"prefix"`)
		assert.Equal(t, []string{"probe", "today missing/manifests/1", "prefix missing/manifests/1"}, l.taken())

		registryRequest(r, http.MethodGet, "/v2/missing/manifests/2")
		assert.Equal(t, []string{"today missing/manifests/2", "prefix missing/manifests/2"}, l.taken(), "still provisional")
	})
	ties := map[string]struct {
		today, prefixed http.HandlerFunc
		status          int
		body            string
	}{
		"both registry answers": {distributionMiss("today"), distributionMiss("prefix"), http.StatusNotFound, `"message":"today"`},
		"neither a registry answer": {
			plainStatusText(http.StatusNotFound, "today's web server"),
			plainStatusText(http.StatusForbidden, "prefix's web server"),
			http.StatusNotFound, "today's web server",
		},
	}
	for name, tc := range ties {
		t.Run("tie, "+name+": today's answer", func(t *testing.T) {
			l := newTwoLayouts(t, tc.today, tc.prefixed)
			r, _ := setupWithDeps(pathProxyRepo(l.remote()))
			w := registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
			assert.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), tc.body)
			assert.Equal(t, []string{"probe", "today missing/manifests/1", "prefix missing/manifests/1"}, l.taken())
		})
	}
	// A cached tag past its age is revalidated: a 304 serves it, in either
	// layout, and decides the layout as a 200 would.
	revalidated := func(t *testing.T, l *twoLayouts) *gin.Engine {
		t.Helper()
		repo := pathProxyRepo(l.URL)
		r, _ := setupWithDeps(repo)
		require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)
		l.taken()
		repo.ProxyConfig["remote_url"] = l.remote()
		repo.ProxyConfig["metadata_max_age"] = 0.000000001
		return r
	}
	t.Run("304 from today's request: settled in front", func(t *testing.T) {
		l := newTwoLayouts(t, notModifiedOr(distributionMiss("today")), serveLayoutManifest)
		r := revalidated(t, l)
		w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, pathPrefixManifest, w.Body.String())
		assert.Equal(t, []string{"probe", "today img/manifests/1"}, l.taken())
		registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
		assert.Equal(t, []string{"today missing/manifests/1"}, l.taken(), "settled in front")
	})
	t.Run("304 from the image-name layout: confirmed", func(t *testing.T) {
		l := newTwoLayouts(t, plainStatusText(http.StatusNotFound, "404 page not found"), notModifiedOr(distributionMiss("prefix")))
		r := revalidated(t, l)
		w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, []string{"probe", "today img/manifests/1", "prefix img/manifests/1"}, l.taken())
		registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
		assert.Equal(t, []string{"prefix missing/manifests/1"}, l.taken(), "confirmed")
	})
}

// A provisional layout on a host whose root does not answer (CR21, CR22): a
// manifest today's request serves is served at once and settles the path in
// front; a missing one gets today's answer once the image-name layout's bound
// runs out, which is logged once, and the layout stays provisional.
func TestProxyManifest_PathPrefix_PrefixTimeout(t *testing.T) {
	logs := observeProxyInfo(t)
	limit := lowerPrefixBound(t)
	reg := newSlowPrefixRegistry(t)
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))
	hung := "GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/"

	for i, ref := range []string{"1", "2"} {
		reg.reset()
		start := time.Now()
		w := registryRequest(r, http.MethodGet, "/v2/no/manifests/"+ref)
		elapsed := time.Since(start)
		require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		assert.Equal(t, manifestUnknown, w.Body.String(), "today's answer, the base's")
		assert.GreaterOrEqual(t, elapsed, limit)
		assert.Less(t, elapsed, limit+2*time.Second, "miss %d: no longer than the bound, give or take", i)
		want := []string{"GET " + reg.prefix + "/v2/no/manifests/" + ref, hung + "no/manifests/" + ref}
		if i == 0 {
			want = append([]string{"GET " + reg.prefix + "/v2/"}, want...)
		}
		assert.Equal(t, want, reg.requests(), "miss %d: still provisional, both layouts", i)
	}
	assert.Equal(t, 1, logs.FilterMessageSnippet("no answer in time").Len(), "logged once per remote_url")

	reg.reset()
	start := time.Now()
	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Less(t, time.Since(start), limit, "served without waiting for the hung root")
	assert.Equal(t, []string{"GET " + reg.prefix + "/v2/img/manifests/1"}, reg.requests())

	reg.reset()
	w = registryRequest(r, http.MethodGet, "/v2/no/manifests/3")
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, []string{"GET " + reg.prefix + "/v2/no/manifests/3"}, reg.requests(), "settled in front: no bound to wait for")
}

// A legacy tag whose repair fails is checked upstream by digest: today's
// request first, and when it serves those bytes the image-name layout is
// never asked (R13, R-5).
func TestProxyManifest_PathPrefix_RepairTodayFirst(t *testing.T) {
	reg := newPathRegistry(t, &pathRegistry{prefix: freshPath("/rp"), image: "img", root: http.NotFound})
	repo := pathProxyRepo(reg.remote())
	r, d := setupWithDeps(repo)
	_, err := base.StorePinnedCopy(context.Background(), d, repo, "/manifests/img/1", "application/vnd.oci.image.manifest.v1+json",
		base.Coords{Name: "img", Version: "1"}, []byte(pathPrefixManifest), &domain.Asset{})
	require.NoError(t, err)
	d.Assets.(*testutil.AssetRepo).CreateErr = errors.New("database unavailable")

	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixManifest, w.Body.String())
	seen := reg.requests()
	assert.Contains(t, seen, "GET "+reg.prefix+"/v2/img/manifests/"+digest(pathPrefixManifest), "checked by digest as today's request")
	for _, s := range seen {
		assert.NotContains(t, s, "GET /v2/", "the image-name layout is never asked: %v", seen)
	}
}

// Once the image-name layout is confirmed, it goes out alone and has no bound
// of its own: a slow answer is still served.
func TestProxyManifest_PathPrefix_ConfirmedHasNoLimit(t *testing.T) {
	var slow atomic.Bool
	l := newTwoLayouts(t, plainStatusText(http.StatusNotFound, "404 page not found"), func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() {
			time.Sleep(600 * time.Millisecond)
		}
		serveLayoutManifest(w, r)
	})
	r, _ := setupWithDeps(pathProxyRepo(l.remote()))
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)
	l.taken()

	lowerPrefixBound(t)
	slow.Store(true)
	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/2")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixManifest, w.Body.String())
	assert.Equal(t, []string{"prefix img/manifests/2"}, l.taken())
}
