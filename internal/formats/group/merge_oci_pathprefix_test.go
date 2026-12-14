package group_test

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

	"github.com/nexspence-oss/nexspence/internal/formats"
)

// A group whose OCI proxy member has a path in its remote_url. When the
// registry lays that path out as the start of the image name (Google Artifact
// Registry), the member serves the short name the client asks the group for;
// when it does not have the image, it misses like any member and the group
// goes on — never a web page relayed or cached as a layer.

const groupLayer = "a layer served through the group"

const groupManifestUnknown = `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`

// groupPathRuns numbers the remote_url paths: what a proxy learns about an
// upstream's layout is remembered per remote_url for the life of the process.
var groupPathRuns atomic.Int64

func groupFreshPath(name string) string {
	return fmt.Sprintf("/%s-%d", name, groupPathRuns.Add(1))
}

// layoutUpstream records every request as "GET /path".
type layoutUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string
}

func newLayoutUpstream(t *testing.T, handler http.HandlerFunc) *layoutUpstream {
	t.Helper()
	up := &layoutUpstream{}
	up.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.seen = append(up.seen, r.Method+" "+r.URL.Path)
		up.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(up.Close)
	return up
}

func (up *layoutUpstream) requests() []string {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]string(nil), up.seen...)
}

func (up *layoutUpstream) reset() {
	up.mu.Lock()
	defer up.mu.Unlock()
	up.seen = nil
}

// serveGroupImage answers a registry route for one image: manifest "1", its
// layer, and MANIFEST_UNKNOWN for anything else.
func serveGroupImage(w http.ResponseWriter, rest, image string) {
	switch rest {
	case image + "/manifests/1":
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		_, _ = w.Write([]byte(ociImageManifest))
	case image + "/blobs/" + ociDigest(groupLayer):
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(groupLayer))
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(groupManifestUnknown))
	}
}

// rootRegistry serves image under /v2/<names...>/ at the host root, like
// registry:2 or GAR. Under prefix it answers like a web server: 404, or a
// redirect to a web page when page is set.
func rootRegistry(t *testing.T, prefix, page string, images ...string) *layoutUpstream {
	t.Helper()
	return newLayoutUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, prefix+"/v2/") {
			if page != "" {
				http.Redirect(w, r, page, http.StatusFound)
				return
			}
			http.NotFound(w, r)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/v2/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		for _, image := range images {
			if strings.HasPrefix(rest, image+"/") {
				serveGroupImage(w, rest, image)
				return
			}
		}
		serveGroupImage(w, rest, "")
	})
}

func webPageServer(t *testing.T) *httptest.Server {
	t.Helper()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>Artifact Registry</body></html>"))
	}))
	t.Cleanup(page.Close)
	return page
}

func groupPull(r *gin.Engine, repoName, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/repository/"+repoName+path, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func filterWith(seen []string, part string) []string {
	var out []string
	for _, s := range seen {
		if strings.Contains(s, part) {
			out = append(out, s)
		}
	}
	return out
}

func countWith(seen []string, part string) int {
	n := 0
	for _, s := range seen {
		if strings.Contains(s, part) {
			n++
		}
	}
	return n
}

// A group [proxy with a prefix, host-only proxy, hosted] serves the short
// name from the prefixed proxy, manifest and blob, and the long name from the
// host-only proxy after the prefixed one misses (CA9, R6).
func TestGroup_OCIPathPrefixMemberServesShortName(t *testing.T) {
	prefix := groupFreshPath("t54-proj") + "/t54-repo"
	long := strings.TrimPrefix(prefix, "/") + "/img"
	reg := rootRegistry(t, prefix, "", long)
	r := ociGroupEngine(
		ociGroup("grp", "pfx", "host", "hosted"),
		proxyOCI("pfx", reg.URL+prefix),
		proxyOCI("host", reg.URL),
		hostedOCI("hosted"),
	)

	w := groupPull(r, "grp", "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "pfx", w.Header().Get("X-Nexspence-Source"))
	assert.Equal(t, ociImageManifest, w.Body.String())

	w = groupPull(r, "grp", "/v2/img/blobs/"+ociDigest(groupLayer))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "pfx", w.Header().Get("X-Nexspence-Source"))
	assert.Equal(t, groupLayer, w.Body.String())

	w = groupPull(r, "grp", "/v2/"+long+"/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "host", w.Header().Get("X-Nexspence-Source"), "the long name is the host-only proxy's")

	assert.Equal(t, []string{"GET " + prefix + "/v2/img/manifests/1"}, filterWith(reg.requests(), "GET "+prefix+"/v2/img/"),
		"the prefixed proxy asks <path>/v2/<name>/ only for the first manifest, before it confirms the layout")
}

// An unconfirmed prefixed member costs at most two manifest requests for an
// image it does not have, and the group goes on to the member that has it;
// the member stays unconfirmed (CA18).
func TestGroup_OCIPathPrefixUnconfirmedMissContinues(t *testing.T) {
	prefix := groupFreshPath("t54-proj") + "/t54-repo"
	reg := rootRegistry(t, prefix, "", strings.TrimPrefix(prefix, "/")+"/img", "other")
	r := ociGroupEngine(
		ociGroup("grp", "pfx", "host", "hosted"),
		proxyOCI("pfx", reg.URL+prefix),
		proxyOCI("host", reg.URL),
		hostedOCI("hosted"),
	)

	w := groupPull(r, "grp", "/v2/other/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "host", w.Header().Get("X-Nexspence-Source"))
	seen := reg.requests()
	pfxManifests := countWith(seen, "/v2/"+strings.TrimPrefix(prefix, "/")+"/other/manifests/") +
		countWith(seen, prefix+"/v2/other/manifests/")
	assert.LessOrEqual(t, pfxManifests, 2, "at most two manifest requests from the prefixed member: %v", seen)

	// Still unconfirmed: a miss straight at the member tries both layouts,
	// today's first.
	reg.reset()
	w = groupPull(r, "pfx", "/v2/missing/manifests/1")
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, []string{
		"GET " + prefix + "/v2/missing/manifests/1",
		"GET /v2/" + strings.TrimPrefix(prefix, "/") + "/missing/manifests/1",
	}, reg.requests())
}

// A group [GAR proxy, unconfirmed, other proxy] with the image only in the
// other proxy: the GAR member misses with the registry's MANIFEST_UNKNOWN —
// not a 502 for the web page — and the group serves from the other proxy,
// manifest and blob, with no web page cached as a layer (CA20, CA21).
func TestGroup_OCIGARMemberMissFallsToOtherProxy(t *testing.T) {
	page := webPageServer(t)
	prefix := groupFreshPath("t54-proj") + "/t54-repo"
	gar := rootRegistry(t, prefix, page.URL+"/landing", strings.TrimPrefix(prefix, "/")+"/img")
	other := rootRegistry(t, "/unused", "", "other")
	var deps formats.Deps
	r := ociGroupEngineWithDeps(func(d *formats.Deps) { deps = *d },
		ociGroup("grpgar", "gar", "host"),
		proxyOCI("gar", gar.URL+prefix),
		proxyOCI("host", other.URL),
	)

	w := groupPull(r, "grpgar", "/v2/other/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "host", w.Header().Get("X-Nexspence-Source"))

	w = groupPull(r, "grpgar", "/v2/other/blobs/"+ociDigest(groupLayer))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "host", w.Header().Get("X-Nexspence-Source"))
	assert.Equal(t, groupLayer, w.Body.String())
	asset, _ := deps.Assets.GetByPath(context.Background(), "gar", "/blobs/other/"+ociDigest(groupLayer))
	assert.Nil(t, asset, "the GAR member caches no web page as a layer")

	direct := groupPull(r, "gar", "/v2/other/manifests/1")
	assert.Equal(t, http.StatusNotFound, direct.Code)
	assert.Equal(t, groupManifestUnknown, direct.Body.String(), "straight at the member: the registry's answer")

	gar.reset()
	groupPull(r, "gar", "/v2/missing/manifests/1")
	assert.Equal(t, []string{
		"GET " + prefix + "/v2/missing/manifests/1",
		"GET /v2/" + strings.TrimPrefix(prefix, "/") + "/missing/manifests/1",
	}, gar.requests(), "still provisional: today's request first")
}

// A reverse proxy that only forwards image routes under its path is pulled
// through a group as today, and a missing image misses as today (CR18).
func TestGroup_OCIReverseProxyMemberLikeBase(t *testing.T) {
	prefix := groupFreshPath("rp")
	rp := newLayoutUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, prefix+"/v2/")
		if !ok || rest == "" {
			http.NotFound(w, r)
			return
		}
		serveGroupImage(w, rest, "img")
	})
	r := ociGroupEngine(ociGroup("grprp", "rp", "hosted"), proxyOCI("rp", rp.URL+prefix), hostedOCI("hosted"))

	w := groupPull(r, "grprp", "/v2/missing/manifests/1")
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())

	w = groupPull(r, "grprp", "/v2/img/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "rp", w.Header().Get("X-Nexspence-Source"))
	w = groupPull(r, "grprp", "/v2/img/blobs/"+ociDigest(groupLayer))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, groupLayer, w.Body.String())

	w = groupPull(r, "grprp", "/v2/missing/manifests/2")
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

// A host-only proxy is pulled through a group exactly as today, a long
// project/repo/image name included: the upstream sees the name and nothing
// else (CR12, R5).
func TestGroup_OCILongNameWorkaroundLikeBase(t *testing.T) {
	for _, image := range []string{"t54-proj/t54-repo/img", "img"} {
		t.Run(image, func(t *testing.T) {
			reg := rootRegistry(t, "/unused", "", image)
			r := ociGroupEngine(ociGroup("grp", "host", "hosted"), proxyOCI("host", reg.URL), hostedOCI("hosted"))

			w := groupPull(r, "grp", "/v2/"+image+"/manifests/1")
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, "host", w.Header().Get("X-Nexspence-Source"))
			w = groupPull(r, "grp", "/v2/"+image+"/blobs/"+ociDigest(groupLayer))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			assert.Equal(t, []string{
				"GET /v2/" + image + "/manifests/1",
				"GET /v2/" + image + "/blobs/" + ociDigest(groupLayer),
			}, reg.requests())
		})
	}
}

// tags/list and _catalog are merged from what the members hold: the prefixed
// member's upstream is not asked, its layout probe included (CR7).
func TestGroup_OCIPathPrefixMergedIndexesNeverProbe(t *testing.T) {
	prefix := groupFreshPath("t54-proj") + "/t54-repo"
	reg := rootRegistry(t, prefix, "", strings.TrimPrefix(prefix, "/")+"/img")
	r := ociGroupEngine(ociGroup("grp", "pfx", "hosted"), proxyOCI("pfx", reg.URL+prefix), hostedOCI("hosted"))
	pushOCIManifest(t, r, "hosted", "img", "7", ociImageManifest)

	tags := decodeTags(t, getGroupTags(r, "grp", "img", ""))
	assert.Equal(t, []string{"7"}, tags.Tags)
	assert.Equal(t, []string{"img"}, decodeCatalog(t, getGroupCatalog(r, "grp", "")))
	assert.Empty(t, reg.requests(), "no request, no probe")
}
