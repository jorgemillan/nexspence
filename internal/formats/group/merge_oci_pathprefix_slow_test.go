package group_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/nexspence-oss/nexspence/internal/formats/group"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A group member whose remote_url path layout is still provisional answers
// within the group's bound: today's request goes first, so what it serves is
// served at once, and the image-name layout — on a host whose root may not
// answer at all — has a bound of its own well inside the group's (CR21,
// CR22). When today's request is the one that hangs, the member is abandoned
// as it would be without the path layout (R-1, spec §9).

// Bounds lowered for these tests: the group waits for a member for
// slowMemberAnswer, and the image-name layout for slowPrefixBound.
const (
	slowMemberAnswer = 2 * time.Second
	slowPrefixBound  = 200 * time.Millisecond
	// slowHangCap drops a hung request nobody canceled, so a missing bound
	// fails a test instead of hanging it.
	slowHangCap = 10 * time.Second
)

func lowerGroupBounds(t *testing.T) {
	t.Helper()
	group.SetMemberAnswerTimeoutForTest(t, slowMemberAnswer)
	t.Cleanup(repoproxy.SetOCIPathPrefixAttemptTimeoutForTest(slowPrefixBound))
}

func observeLayoutLog(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.InfoLevel)
	repoproxy.SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { repoproxy.SetLogger(nil) })
	return logs
}

// slowLayouts is an upstream with image "img" under prefix. <prefix>/v2/ is a
// registry's API root when front is set, and a 404 page otherwise (the layout
// is then provisional). Today's routes, <prefix>/v2/<rest>, and the image-name
// layout's, /v2/<prefix>/<rest>, serve the image unless told to hang.
func slowLayouts(t *testing.T, prefix string, front, todayHangs, prefixHangs bool) *layoutUpstream {
	t.Helper()
	stop := make(chan struct{})
	hang := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-stop:
		case <-time.After(slowHangCap):
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}
	named := "/v2/" + strings.TrimPrefix(prefix, "/") + "/"
	up := newLayoutUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == prefix+"/v2/":
			if front {
				w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
				return
			}
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, prefix+"/v2/"):
			if todayHangs {
				hang(w, r)
				return
			}
			serveGroupImage(w, strings.TrimPrefix(r.URL.Path, prefix+"/v2/"), "img")
		case strings.HasPrefix(r.URL.Path, named):
			if prefixHangs {
				hang(w, r)
				return
			}
			serveGroupImage(w, strings.TrimPrefix(r.URL.Path, named), "img")
		default:
			http.NotFound(w, r)
		}
	})
	t.Cleanup(func() { close(stop) }) // before the server's Close, which waits for the handlers
	return up
}

// A reverse proxy under /slowpfx — 404 at <path>/v2/, image routes forwarded —
// on a host whose root does not answer (the montage of T14). Through the
// group, the manifest and the blob come from today's request at once, the
// hung root never asked; the first manifest settles the path in front. A blob
// asked before any manifest is served the same way and decides nothing (CR21).
func TestGroup_OCIProvisionalMemberServesWithoutPrefix(t *testing.T) {
	lowerGroupBounds(t)

	t.Run("manifest first", func(t *testing.T) {
		prefix := groupFreshPath("slowpfx")
		up := slowLayouts(t, prefix, false, false, true)
		r := ociGroupEngine(ociGroup("grp", "slow", "hosted"), proxyOCI("slow", up.URL+prefix), hostedOCI("hosted"))

		for i := range 2 {
			start := time.Now()
			w := groupPull(r, "grp", "/v2/img/manifests/1")
			require.Equal(t, http.StatusOK, w.Code, "%d: %s", i, w.Body.String())
			assert.Equal(t, "slow", w.Header().Get("X-Nexspence-Source"))
			assert.Less(t, time.Since(start), slowMemberAnswer/2, "%d: well within the group's bound", i)
		}
		start := time.Now()
		w := groupPull(r, "grp", "/v2/img/blobs/"+ociDigest(groupLayer))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "slow", w.Header().Get("X-Nexspence-Source"))
		assert.Equal(t, groupLayer, w.Body.String())
		assert.Less(t, time.Since(start), slowMemberAnswer/2)

		// Settled in front: a miss straight at the member goes out once.
		w = groupPull(r, "slow", "/v2/no/manifests/1")
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, []string{
			"GET " + prefix + "/v2/",
			"GET " + prefix + "/v2/img/manifests/1",
			"GET " + prefix + "/v2/img/blobs/" + ociDigest(groupLayer),
			"GET " + prefix + "/v2/no/manifests/1",
		}, up.requests(), "the hung root is never asked")
	})

	t.Run("blob before any manifest", func(t *testing.T) {
		prefix := groupFreshPath("slowpfx")
		up := slowLayouts(t, prefix, false, false, true)
		r := ociGroupEngine(ociGroup("grp", "slow", "hosted"), proxyOCI("slow", up.URL+prefix), hostedOCI("hosted"))

		start := time.Now()
		w := groupPull(r, "grp", "/v2/img/blobs/"+ociDigest(groupLayer))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "slow", w.Header().Get("X-Nexspence-Source"))
		assert.Equal(t, groupLayer, w.Body.String())
		assert.Less(t, time.Since(start), slowMemberAnswer/2)
		assert.Equal(t, []string{
			"GET " + prefix + "/v2/",
			"GET " + prefix + "/v2/img/blobs/" + ociDigest(groupLayer),
		}, up.requests(), "one request, as the base makes, after the probe")

		// Still provisional: the next manifest goes out as today's request
		// and settles the path in front, the hung root still never asked.
		up.reset()
		require.Equal(t, http.StatusOK, groupPull(r, "grp", "/v2/img/manifests/1").Code)
		assert.Equal(t, []string{"GET " + prefix + "/v2/img/manifests/1"}, up.requests())
	})
}

// The same montage, an image and a blob that nobody has: the member's miss
// comes once the image-name layout's bound runs out — today's answer, the
// base's — and the group goes on to the hosted member and answers its own
// 404, never a 502 for a member that did not answer. Each miss asks the hung
// root once; the bound running out is logged once, and nothing is confirmed
// (CR22).
func TestGroup_OCIProvisionalMissWithinBound(t *testing.T) {
	lowerGroupBounds(t)
	logs := observeLayoutLog(t)
	prefix := groupFreshPath("slowpfx")
	up := slowLayouts(t, prefix, false, false, true)
	r := ociGroupEngine(ociGroup("grp", "slow", "hosted"), proxyOCI("slow", up.URL+prefix), hostedOCI("hosted"))
	named := "GET /v2/" + strings.TrimPrefix(prefix, "/") + "/"

	missingBlob := "/v2/no/blobs/" + ociDigest("no such layer")
	for i, target := range []string{"/v2/no/manifests/1", missingBlob, "/v2/no/manifests/2"} {
		up.reset()
		start := time.Now()
		w := groupPull(r, "grp", target)
		elapsed := time.Since(start)
		assert.Equal(t, http.StatusNotFound, w.Code, "%s: %s", target, w.Body.String())
		assert.Contains(t, w.Body.String(), "artifact not found in any member", target)
		assert.GreaterOrEqual(t, elapsed, slowPrefixBound, target)
		assert.Less(t, elapsed, slowPrefixBound+time.Second, "%s: the bound, give or take, inside the group's", target)
		var hung []string
		for _, s := range up.requests() {
			if strings.HasPrefix(s, named) {
				hung = append(hung, s)
			}
		}
		assert.Len(t, hung, 1, "%d: one request to the hung root per miss: %v", i, up.requests())
	}
	assert.Equal(t, 1, logs.FilterMessageSnippet("no answer in time").Len(), "logged once per remote_url")
	assert.Zero(t, logs.FilterMessageSnippet("confirmed").Len())
	assert.Zero(t, logs.FilterMessageSnippet("settled").Len())
}

// Today's request hangs and the image-name layout would serve (R-1, spec
// §9). Through the group, the member waits for today's request and is
// abandoned at the group's bound — the same answer the group gives for a twin
// member whose path is settled in front, which is what the base does on this
// upstream. The layout is not confirmed by the group. Accepted: no worse than
// the base, which does not serve this montage either.
func TestGroup_OCITodayHangsLikeBase(t *testing.T) {
	lowerGroupBounds(t)
	logs := observeLayoutLog(t)

	answer := func(front bool) (int, string, time.Duration) {
		prefix := groupFreshPath("slowfront")
		up := slowLayouts(t, prefix, front, true, false)
		r := ociGroupEngine(ociGroup("grp", "slow", "hosted"), proxyOCI("slow", up.URL+prefix), hostedOCI("hosted"))
		start := time.Now()
		w := groupPull(r, "grp", "/v2/img/manifests/1")
		return w.Code, w.Body.String(), time.Since(start)
	}
	twinStatus, twinBody, _ := answer(true)
	status, body, elapsed := answer(false)

	assert.Equal(t, twinStatus, status, "the base's answer: %s", body)
	assert.Equal(t, twinBody, body)
	assert.Equal(t, http.StatusBadGateway, status, "the member did not answer in time, as in the base")
	assert.GreaterOrEqual(t, elapsed, slowMemberAnswer)
	assert.Zero(t, logs.FilterMessageSnippet("confirmed").Len(), "not confirmed through the group")
}
