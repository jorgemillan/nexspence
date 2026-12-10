package oci_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		"GET /v2/" + gar.named("img") + "/blobs/" + digest(pathPrefixLayer),
	}, gar.requests(), "one probe, then the image-name layout; the GET is a cache hit")
	asset, err := d.Assets.GetByPath(context.Background(), "proxy", "/blobs/img/"+digest(pathPrefixLayer))
	require.NoError(t, err)
	require.NotNil(t, asset, "cached under the client's name")
}

// A registry under the remote_url path, with nothing at <path>/v2/: a blob
// asked before any manifest is served by today's request after one attempt
// in the image-name layout, and decides nothing — the next manifest does
// (CA19, R13).
func TestProxyBlob_PathPrefix_ProvisionalFallsBackToToday(t *testing.T) {
	reg := newPathRegistry(t, &pathRegistry{prefix: freshPath("/rp"), image: "img", root: http.NotFound})
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))
	other := "GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/img/"

	w := registryRequest(r, http.MethodGet, layerPath("img"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, pathPrefixLayer, w.Body.String())
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		other + "blobs/" + digest(pathPrefixLayer),
		"GET " + reg.prefix + "/v2/img/blobs/" + digest(pathPrefixLayer),
	}, reg.requests())

	// Still provisional: the manifest tries the image-name layout first, and
	// today's request settles it.
	reg.reset()
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)
	assert.Equal(t, []string{other + "manifests/1", "GET " + reg.prefix + "/v2/img/manifests/1"}, reg.requests())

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
