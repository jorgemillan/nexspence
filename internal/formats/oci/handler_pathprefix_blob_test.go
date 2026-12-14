package oci_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// Blobs of a proxy whose remote_url path is the start of the image name: the
// same layout as its manifests, decided only when a blob is not cached, and
// never an HTML page cached as a layer.

func layerPath(image string) string {
	return "/v2/" + image + "/blobs/" + digest(pathPrefixLayer)
}

func TestProxyBlob_PathPrefix_Shapes(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, d := setupWithDeps(pathProxyRepo(gar.remote()))

	w := registryRequest(r, http.MethodHead, layerPath("img"))
	require.Equal(t, http.StatusOK, w.Code, "HEAD: %s", w.Body.String())
	w = registryRequest(r, http.MethodGet, layerPath("img"))
	require.Equal(t, http.StatusOK, w.Code, "GET: %s", w.Body.String())
	require.Equal(t, pathPrefixLayer, w.Body.String())

	assert.Equal(t, []string{
		"GET " + gar.prefix + "/v2/",
		"GET " + gar.prefix + "/v2/img/blobs/" + digest(pathPrefixLayer),
		"GET /v2/" + gar.named("img") + "/blobs/" + digest(pathPrefixLayer),
	}, gar.requests(), "one probe, today's request (a web page), then the image-name layout; the GET is a cache hit")
	asset, err := d.Assets.GetByPath(context.Background(), "proxy", "/blobs/img/"+digest(pathPrefixLayer))
	require.NoError(t, err)
	require.NotNil(t, asset, "cached under the client's name")
}

// A registry under the remote_url path, with nothing at <path>/v2/: a blob
// asked before any manifest is served by today's request, the image-name
// layout never asked, and decides nothing — the next manifest does (CA19,
// R13).
func TestProxyBlob_PathPrefix_ProvisionalFallsBackToToday(t *testing.T) {
	reg := newPathRegistry(t, &pathRegistry{prefix: freshPath("/rp"), image: "img", root: http.NotFound})
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))
	other := "GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/img/"

	w := registryRequest(r, http.MethodGet, layerPath("img"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, pathPrefixLayer, w.Body.String())
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		"GET " + reg.prefix + "/v2/img/blobs/" + digest(pathPrefixLayer),
	}, reg.requests(), "one request, as the base makes, after the probe")

	// Still provisional: the manifest goes out as today's request, which
	// serves it and settles the layout; the image-name layout is never asked.
	reg.reset()
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)
	assert.Equal(t, []string{"GET " + reg.prefix + "/v2/img/manifests/1"}, reg.requests())
	for _, seen := range reg.requests() {
		assert.NotContains(t, seen, other)
	}

	reg.reset()
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/2").Code)
	assert.Equal(t, []string{"GET " + reg.prefix + "/v2/img/manifests/2"}, reg.requests(), "settled on today's layout")
}

// GAR does not have the blob and today's request ends at a web page: the
// registry's 404 reaches the client, and no HTML is cached as a layer (CA21).
func TestProxyBlob_PathPrefix_HTMLNeverCached(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, d := setupWithDeps(pathProxyRepo(gar.remote()))

	w := registryRequest(r, http.MethodGet, layerPath("other"))
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	assert.Equal(t, manifestUnknown, w.Body.String())
	asset, _ := d.Assets.GetByPath(context.Background(), "proxy", "/blobs/other/"+digest(pathPrefixLayer))
	assert.Nil(t, asset)
	keys, err := d.BlobStore.ListKeys(context.Background())
	require.NoError(t, err)
	assert.Empty(t, keys, "nothing stored")
}

// A cached blob is served without any request, the probe included (CA6, I5).
func TestProxyBlob_PathPrefix_CachedBlobNeverProbes(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	repo := pathProxyRepo(gar.remote())
	r, _ := setupWithDeps(repo)
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, layerPath("img")).Code)

	repo.ProxyConfig["remote_url"] = gar.URL + freshPath("/proj") + "/repo"
	gar.reset()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := registryRequest(r, method, layerPath("img"))
		require.Equal(t, http.StatusOK, w.Code, method)
	}
	assert.Empty(t, gar.requests(), "no request, no probe")
}

// A blob name with a dot segment never leaves when remote_url has a path
// (CA23).
func TestProxyBlob_PathPrefix_DotSegments(t *testing.T) {
	names := []string{"..", "a/../b", "a/%2e%2e/b", "%252e%252e/otro-proyecto/img", "../../otro-proyecto/img"}
	for _, layout := range []string{"provisional", "confirmed", "path in front"} {
		t.Run(layout, func(t *testing.T) {
			var reg *rootRegistry
			reg = newRootRegistry(t, &rootRegistry{prefix: freshPath("/proj") + "/repo", image: "img", underPath: func(w http.ResponseWriter, r *http.Request) {
				if layout == "path in front" && r.URL.Path == reg.prefix+"/v2/" {
					w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
					return
				}
				http.NotFound(w, r)
			}})
			r, _ := setupWithDeps(pathProxyRepo(reg.remote()))
			settle := "/v2/missing/manifests/1"
			if layout == "confirmed" {
				settle = "/v2/img/manifests/1"
			}
			registryRequest(r, http.MethodGet, settle)
			reg.reset()

			for _, name := range names {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					w := registryRequest(r, method, layerPath(name))
					assert.GreaterOrEqual(t, w.Code, 400, "%s %s", method, name)
					assert.Less(t, w.Code, 500, "%s %s: a client error: %s", method, name, w.Body.String())
				}
			}
			assert.Empty(t, reg.requests(), "nothing leaves")
		})
	}
}

// GAR does not have the blob: today's request goes first and ends at the web
// page, then the image-name layout answers BLOB_UNKNOWN-like 404, which the
// client gets. Nothing is cached (CA21).
func TestProxyBlob_PathPrefix_GARTodayFirst(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, d := setupWithDeps(pathProxyRepo(gar.remote()))

	w := registryRequest(r, http.MethodGet, layerPath("other"))
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	assert.Equal(t, manifestUnknown, w.Body.String())
	assert.Equal(t, []string{
		"GET " + gar.prefix + "/v2/",
		"GET " + gar.prefix + "/v2/other/blobs/" + digest(pathPrefixLayer),
		"GET /v2/" + gar.named("other") + "/blobs/" + digest(pathPrefixLayer),
	}, gar.requests(), "probe, today's request, then the image-name layout")
	assert.Len(t, page.authorizations(), 2, "the page gets the probe and today's request")
	asset, _ := d.Assets.GetByPath(context.Background(), "proxy", "/blobs/other/"+digest(pathPrefixLayer))
	assert.Nil(t, asset)
	keys, err := d.BlobStore.ListKeys(context.Background())
	require.NoError(t, err)
	assert.Empty(t, keys, "nothing stored")
}

// newSlowPrefixRegistry is a registry under a path behind a reverse proxy that
// only forwards image routes — 404 at <path>/v2/, so the layout is
// provisional — on a host whose root does not answer: a request in the
// image-name layout hangs until it is canceled.
func newSlowPrefixRegistry(t *testing.T) *pathRegistry {
	t.Helper()
	reg := &pathRegistry{prefix: freshPath("/slowpfx"), image: "img", root: http.NotFound}
	stop := make(chan struct{})
	reg.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/") {
			reg.record(r.Method + " " + r.URL.Path)
			select {
			case <-r.Context().Done():
			case <-stop:
			case <-time.After(3 * time.Second):
				// Nobody canceled it: drop the connection, so a missing
				// bound fails the test instead of hanging it.
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		reg.serve(w, r)
	}))
	t.Cleanup(reg.Close)
	t.Cleanup(func() { close(stop) }) // before Close, which waits for the handlers
	return reg
}

// lowerPrefixBound lowers the image-name layout's bound for the test.
func lowerPrefixBound(t *testing.T) time.Duration {
	t.Helper()
	const limit = 200 * time.Millisecond
	t.Cleanup(repoproxy.SetOCIPathPrefixAttemptTimeoutForTest(limit))
	return limit
}

func observeProxyInfo(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.InfoLevel)
	repoproxy.SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { repoproxy.SetLogger(nil) })
	return logs
}

// A provisional layout on a host whose root does not answer (CR21, CR22): a
// blob today's request serves is served at once, the image-name layout never
// asked; a missing blob gets today's answer once the image-name layout's
// bound runs out, which is logged once. The layout stays provisional.
func TestProxyBlob_PathPrefix_PrefixTimeout(t *testing.T) {
	logs := observeProxyInfo(t)
	limit := lowerPrefixBound(t)
	reg := newSlowPrefixRegistry(t)
	r, d := setupWithDeps(pathProxyRepo(reg.remote()))
	hung := "GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/img/blobs/"

	w := registryRequest(r, http.MethodGet, layerPath("img"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixLayer, w.Body.String())
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		"GET " + reg.prefix + "/v2/img/blobs/" + digest(pathPrefixLayer),
	}, reg.requests(), "served by today's request; the hung root is never asked")

	missing := "/v2/img/blobs/" + digest("not a layer")
	for i := range 2 {
		reg.reset()
		start := time.Now()
		w = registryRequest(r, http.MethodGet, missing)
		elapsed := time.Since(start)
		require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		assert.Equal(t, manifestUnknown, w.Body.String(), "today's answer, the base's")
		assert.GreaterOrEqual(t, elapsed, limit)
		assert.Less(t, elapsed, limit+2*time.Second, "miss %d: no longer than the bound, give or take", i)
		assert.Equal(t, []string{
			"GET " + reg.prefix + missing,
			hung + digest("not a layer"),
		}, reg.requests(), "miss %d: still provisional, so both layouts", i)
	}
	asset, _ := d.Assets.GetByPath(context.Background(), "proxy", "/blobs/img/"+digest("not a layer"))
	assert.Nil(t, asset)
	assert.Equal(t, 1, logs.FilterMessageSnippet("no answer in time").Len(), "logged once per remote_url")
}
