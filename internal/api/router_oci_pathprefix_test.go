package api

import (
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
	"github.com/nexspence-oss/nexspence/internal/formats/oci"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

var pathPrefixRuns atomic.Int64

// A Docker proxy with a path in its remote_url works out, on its first
// request upstream, how the registry lays that path out — one request to
// <remote_url>/v2/. A routing rule that refuses the path is applied before the
// handler, so a refused request reaches the upstream in no way, that one
// included (#642).
func TestServeDockerV2_PathPrefixProxy_RoutingRuleNeverProbes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{} // the test upstream is on loopback
	t.Cleanup(func() { repoproxy.UpstreamClient = prev })

	const manifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}`
	prefix := fmt.Sprintf("/routing-%d/repo", pathPrefixRuns.Add(1))
	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		switch {
		case r.URL.Path == prefix+"/v2/":
			// A registry served under the path, as Artifactory or Nexus do.
			w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		case strings.HasSuffix(r.URL.Path, "/library/alpine/manifests/3"):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(manifest))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	requests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}

	proxy, rules := proxyWithBlockRule(t, domain.FormatDocker)
	proxy.ProxyConfig = map[string]any{"remote_url": up.URL + prefix}
	repos := testutil.NewRepoRepo(proxy)
	h := oci.New(formats.Deps{
		Repos:      repos,
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(),
		Assets:     testutil.NewAssetRepo(),
		BlobStore:  testutil.NewBlobStore(),
		BaseURL:    "http://localhost:8080",
	})
	r := gin.New()
	r.Any("/v2/:repoName/*dockerpath", serveDockerV2(repos, rules, h, map[string]formats.FormatHandler{"docker": h}))

	for _, target := range []string{
		"/v2/p/acme/app/manifests/1.0",
		"/v2/p/acme/app/blobs/sha256:" + strings.Repeat("a", 64),
		"/v2/p/acme/app/referrers/sha256:" + strings.Repeat("a", 64),
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		assert.Equal(t, http.StatusNotFound, w.Code, target)
	}
	assert.Empty(t, requests(), "a refused path reaches the upstream in no way, the layout probe included")

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v2/p/library/alpine/manifests/3", nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, manifest, w.Body.String())
	assert.Contains(t, requests(), prefix+"/v2/library/alpine/manifests/3", "an allowed path goes upstream as today")
}
