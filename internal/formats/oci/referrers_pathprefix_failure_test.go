package oci_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// While the image-name layout is provisional, today's request goes first and
// a registry's 404 in the image-name layout may only mean "not under this
// name". If today's request fails to look — a refusal, a server error, no
// answer — nothing is known about the subject's referrers, and unless the
// image-name layout lists them the client gets what the proxy without the
// path layout gives it: a 502, never an empty index a policy gate would read
// as "unsigned" (I3).

// referrersFailure is how today's referrers request fails.
type referrersFailure struct {
	name   string
	answer http.HandlerFunc
	// empty is the empty index of an upstream with no referrers API (404,
	// 405, 501); every other failure is a 502.
	empty bool
}

func plainStatus(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "%d %s", status, http.StatusText(status))
	}
}

func dropConnection(w http.ResponseWriter, _ *http.Request) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// indexCutShort promises more of an index than it sends.
func indexCutShort(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", mediaTypeIndex)
	w.Header().Set("Content-Length", "4096")
	_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[`))
}

// indexOverLimit is a 16 MiB index and one byte more.
func indexOverLimit(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", mediaTypeIndex)
	_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[` + strings.Repeat(" ", 16<<20) + `]}`))
}

const mediaTypeIndex = "application/vnd.oci.image.index.v1+json"

func referrersFailures() []referrersFailure {
	failures := []referrersFailure{
		{name: "connection dropped", answer: dropConnection},
		{name: "index cut short", answer: indexCutShort},
		{name: "index over the limit", answer: indexOverLimit},
	}
	for _, status := range []int{
		http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusServiceUnavailable,
	} {
		failures = append(failures, referrersFailure{name: fmt.Sprint(status), answer: plainStatus(status)})
	}
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
		failures = append(failures, referrersFailure{name: fmt.Sprint(status), answer: plainStatus(status), empty: true})
	}
	return failures
}

// referrersFailingToday is a registry at the host root whose image-name
// layout does not hold the image, and where today's referrers request under
// prefix fails. front makes <prefix>/v2/ a registry's API root, so the proxy
// asks today's request only, as without the path layout; otherwise it is a
// 404 page and the layout is provisional.
func referrersFailingToday(t *testing.T, prefix string, front bool, fail http.HandlerFunc) *rootRegistry {
	t.Helper()
	return newRootRegistry(t, &rootRegistry{prefix: prefix, image: "img", underPath: func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != prefix+"/v2/":
			fail(w, r)
		case front:
			w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		default:
			http.NotFound(w, r)
		}
	}})
}

// referrersAnswer is what a client and the failure record get, with the
// upstream's address replaced by a placeholder.
type referrersAnswer struct {
	status      int
	contentType string
	body        string
	events      []string
}

func referrersAnswerOf(r *gin.Engine, disp *recordingDispatcher, upstreamURL string) referrersAnswer {
	w := registryRequest(r, http.MethodGet, referrersTarget("other"))
	answer := referrersAnswer{
		status:      w.Code,
		contentType: w.Header().Get("Content-Type"),
		body:        strings.ReplaceAll(w.Body.String(), upstreamURL, "UPSTREAM"),
	}
	for _, e := range disp.events {
		answer.events = append(answer.events, strings.ReplaceAll(
			fmt.Sprint(e.Repository, " ", e.Asset["path"], " ", e.Asset["upstream"], " ", e.Asset["error"]), upstreamURL, "UPSTREAM"))
	}
	return answer
}

func TestReferrers_PathPrefix_TodayFailureIsNotEmpty(t *testing.T) {
	for _, failure := range referrersFailures() {
		t.Run(failure.name, func(t *testing.T) {
			prefix := freshPath("/proj") + "/repo"

			// Without the path layout: today's request only, as in the base.
			front := referrersFailingToday(t, prefix, true, failure.answer)
			frontDisp := &recordingDispatcher{}
			want := referrersAnswerOf(setupWithWebhooks(pathProxyRepo(front.remote()), frontDisp), frontDisp, front.URL)
			require.Equal(t, []string{
				"GET " + prefix + "/v2/",
				"GET " + prefix + "/v2/other/referrers/" + digest(pathPrefixManifest),
			}, withoutRepeats(front.requests()), "the reference proxy asks today's request only")

			reg := referrersFailingToday(t, prefix, false, failure.answer)
			disp := &recordingDispatcher{}
			got := referrersAnswerOf(setupWithWebhooks(pathProxyRepo(reg.remote()), disp), disp, reg.URL)
			require.Equal(t, []string{
				"GET " + prefix + "/v2/",
				"GET " + prefix + "/v2/other/referrers/" + digest(pathPrefixManifest),
				"GET /v2/" + reg.named("other") + "/referrers/" + digest(pathPrefixManifest),
			}, withoutRepeats(reg.requests()), "today's request, then the image-name layout")

			if failure.empty {
				assert.Equal(t, http.StatusOK, got.status, got.body)
				assert.JSONEq(t, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`, got.body)
			} else {
				assert.Equal(t, http.StatusBadGateway, got.status, "a failure to look is never an absence: %s", got.body)
				assert.NotContains(t, got.body, `"manifests"`)
			}
			assert.Equal(t, want, got, "what the proxy without the path layout answers")
		})
	}
}

// Today's request fails to look, in every way, and the image-name layout lists
// the referrers: its index is the answer.
func TestReferrers_PathPrefix_TodayFailurePrefixServes(t *testing.T) {
	for _, failure := range referrersFailures() {
		t.Run(failure.name, func(t *testing.T) {
			prefix := freshPath("/proj") + "/repo"
			reg := referrersFailingToday(t, prefix, false, failure.answer)
			r, _ := setupWithDeps(pathProxyRepo(reg.remote()))

			w := registryRequest(r, http.MethodGet, referrersTarget("img"))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, pathPrefixIndex, w.Body.String())
			assert.Equal(t, []string{
				"GET " + prefix + "/v2/",
				"GET " + prefix + "/v2/img/referrers/" + digest(pathPrefixManifest),
				"GET /v2/" + reg.named("img") + "/referrers/" + digest(pathPrefixManifest),
			}, withoutRepeats(reg.requests()), "today's request, then the image-name layout")
		})
	}
}

// A provisional layout on a host whose root does not answer (CR22): today's
// request lists the referrers at once; when it has none, its answer stands
// once the image-name layout's bound runs out, which is logged once.
func TestReferrers_PathPrefix_PrefixTimeout(t *testing.T) {
	logs := observeProxyInfo(t)
	limit := lowerPrefixBound(t)
	reg := newSlowPrefixRegistry(t)
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))

	start := time.Now()
	w := registryRequest(r, http.MethodGet, referrersTarget("img"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixIndex, w.Body.String())
	assert.Less(t, time.Since(start), limit, "served without waiting for the hung root")
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		"GET " + reg.prefix + "/v2/img/referrers/" + digest(pathPrefixManifest),
	}, reg.requests())

	for i := range 2 {
		reg.reset()
		start = time.Now()
		w = registryRequest(r, http.MethodGet, referrersTarget("other"))
		elapsed := time.Since(start)
		requireEmptyIndex(t, w)
		assert.GreaterOrEqual(t, elapsed, limit)
		assert.Less(t, elapsed, limit+2*time.Second, "lookup %d: no longer than the bound, give or take", i)
		assert.Equal(t, []string{
			"GET " + reg.prefix + "/v2/other/referrers/" + digest(pathPrefixManifest),
			"GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/other/referrers/" + digest(pathPrefixManifest),
		}, reg.requests(), "lookup %d: still provisional, both layouts", i)
	}
	assert.Equal(t, 1, logs.FilterMessageSnippet("no answer in time").Len(), "logged once per remote_url")
}

// withoutRepeats drops a request repeated right after itself: the HTTP client
// retries a GET once on a reused connection that closed before answering.
func withoutRepeats(seen []string) []string {
	var out []string
	for _, s := range seen {
		if len(out) > 0 && out[len(out)-1] == s {
			continue
		}
		out = append(out, s)
	}
	return out
}

// The failure record of the image-name layout names the URL it ended at,
// without remote_url's userinfo, and without the query or fragment of a
// redirect's target: a signed storage URL carries its signature there.
func TestReferrers_PathPrefix_FailureRecordHidesRedirectQuery(t *testing.T) {
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("storage failed"))
	}))
	defer storage.Close()
	signed := storage.URL + "/bucket/referrers?X-Goog-Signature=sig-secret&X-Goog-Credential=cred-secret#frag-secret"

	prefix := freshPath("/proj") + "/repo"
	named := "/v2/" + strings.TrimPrefix(prefix, "/") + "/img/"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == named+"manifests/1":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(pathPrefixManifest))
		case strings.HasPrefix(r.URL.Path, named+"referrers/"):
			http.Redirect(w, r, signed, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	remote := strings.Replace(up.URL, "http://", "http://ref-user:ref-secret@", 1) + prefix
	disp := &recordingDispatcher{}
	r := setupWithWebhooks(pathProxyRepo(remote), disp)

	// A manifest served in the image-name layout confirms it: one attempt.
	require.Equal(t, http.StatusOK, registryRequest(r, http.MethodGet, "/v2/img/manifests/1").Code)
	w := registryRequest(r, http.MethodGet, referrersTarget("img")+"?artifactType=application%2Fexample")
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())

	require.NotEmpty(t, disp.events)
	last := disp.events[len(disp.events)-1]
	assert.Equal(t, storage.URL+"/bucket/referrers", last.Asset["upstream"], "the URL the request ended at, and nothing more")
	for _, field := range []string{"upstream", "error", "path"} {
		value := fmt.Sprint(last.Asset[field])
		for _, leak := range []string{"sig-secret", "cred-secret", "frag-secret", "X-Goog", "?", "#", "ref-user", "ref-secret"} {
			assert.NotContains(t, value, leak, field)
		}
	}
	for _, leak := range []string{"sig-secret", "cred-secret", "frag-secret", "ref-secret"} {
		assert.NotContains(t, w.Body.String(), leak)
	}
}
