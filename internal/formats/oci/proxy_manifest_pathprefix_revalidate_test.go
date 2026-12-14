package oci_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A cached tag revalidated while the image-name layout is still provisional:
// today's request goes first and is not served; the upstream's 304 in the
// image-name layout serves the request and confirms it, so the next miss goes
// out once.
func TestProxyManifest_PathPrefix_RevalidationNotModifiedConfirms(t *testing.T) {
	prefix := freshPath("/proj") + "/repo"
	named := "/v2/" + strings.TrimPrefix(prefix, "/") + "/"
	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/v2/img/manifests/1": // the proxy before it had a path
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(pathPrefixManifest))
		case named + "img/manifests/1":
			if r.Header.Get("If-Modified-Since") == "" {
				t.Error("the revalidation is conditional")
			}
			w.WriteHeader(http.StatusNotModified)
		case named + "missing/manifests/1":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(manifestUnknown))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	taken := func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := seen
		seen = nil
		return got
	}

	// The tag is cached first, through remote_url without a path.
	repo := pathProxyRepo(up.URL)
	r, _ := setupWithDeps(repo)
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)
	taken()

	repo.ProxyConfig["remote_url"] = up.URL + prefix
	repo.ProxyConfig["metadata_max_age"] = 0.000000001
	w := registryRequest(r, http.MethodGet, "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixManifest, w.Body.String())
	assert.Equal(t, []string{prefix + "/v2/", prefix + "/v2/img/manifests/1", named + "img/manifests/1"}, taken(),
		"the probe (404: provisional), today's request (404), then the 304 in the image-name layout")

	w = registryRequest(r, http.MethodGet, "/v2/missing/manifests/1")
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, []string{named + "missing/manifests/1"}, taken(), "confirmed: one request")
}
