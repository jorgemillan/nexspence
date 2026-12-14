package repoproxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// While the image-name layout is provisional, today's request goes out first
// and the image-name layout only when today's does not serve. When neither
// serves, a registry's answer beats one that is not, and between two alike
// today's — the first — stands: what the client got before the image-name
// layout existed.

// attemptKind is how one layout answers in the choice table.
type attemptKind string

const (
	kindServed attemptKind = "served"   // 200 with the layer
	kindShaped attemptKind = "registry" // 404 with a Distribution error body
	kindPlain  attemptKind = "plain"    // 404 from a web server, text
	kindHTML   attemptKind = "html"     // 200 web page
	kindError  attemptKind = "error"    // no answer at all
)

func kindHandler(kind attemptKind, side string) http.HandlerFunc {
	switch kind {
	case kindServed:
		return layer
	case kindShaped:
		return registryMiss(`{"errors":[{"code":"BLOB_UNKNOWN","message":"` + side + `"}]}`)
	case kindPlain:
		return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "not here: "+side, http.StatusNotFound) }
	case kindHTML:
		return htmlPage
	}
	return nil
}

// kindAnswer is what the client gets when that layout's answer stands.
func kindAnswer(kind attemptKind, side string) (int, string) {
	switch kind {
	case kindServed:
		return http.StatusOK, attemptLayer
	case kindShaped:
		return http.StatusNotFound, `{"errors":[{"code":"BLOB_UNKNOWN","message":"` + side + `"}]}`
	case kindPlain:
		return http.StatusNotFound, "not here: " + side + "\n"
	}
	return http.StatusBadGateway, ""
}

func TestServeGET_Attempts_ChoiceTable(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	// winner names whose answer the client gets: "today" or "prefix".
	cases := []struct {
		today, prefix attemptKind
		winner        string
	}{
		{kindServed, kindServed, "today"},
		{kindServed, kindShaped, "today"},
		{kindServed, kindPlain, "today"},
		{kindServed, kindHTML, "today"},
		{kindServed, kindError, "today"},

		{kindShaped, kindServed, "prefix"},
		{kindShaped, kindShaped, "today"},
		{kindShaped, kindPlain, "today"},
		{kindShaped, kindHTML, "today"},
		{kindShaped, kindError, "today"},

		{kindPlain, kindServed, "prefix"},
		{kindPlain, kindShaped, "prefix"},
		{kindPlain, kindPlain, "today"},
		{kindPlain, kindHTML, "today"},
		{kindPlain, kindError, "today"},

		{kindHTML, kindServed, "prefix"},
		{kindHTML, kindShaped, "prefix"},
		{kindHTML, kindPlain, "today"},
		{kindHTML, kindHTML, "today"},
		{kindHTML, kindError, "today"},

		{kindError, kindServed, "prefix"},
		{kindError, kindShaped, "prefix"},
		{kindError, kindPlain, "today"},
		{kindError, kindHTML, "today"},
		{kindError, kindError, "today"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("today %s, prefix %s", tc.today, tc.prefix), func(t *testing.T) {
			routes := map[string]http.HandlerFunc{}
			if h := kindHandler(tc.today, "today"); h != nil {
				routes[today] = h
			}
			if h := kindHandler(tc.prefix, "prefix"); h != nil {
				routes[prefix] = h
			}
			live := newAttemptUpstream(t, routes)
			remote, prefixBase := live.URL+"/rp", live.URL
			if tc.today == kindError {
				remote = closed.URL + "/rp"
			}
			if tc.prefix == kindError {
				prefixBase = closed.URL
			}
			repo := attemptRepo(remote)
			d := makeDeps(repo)

			w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(prefixBase, nil)}, false)

			kind := tc.today
			if tc.winner == "prefix" {
				kind = tc.prefix
			}
			status, body := kindAnswer(kind, tc.winner)
			assert.Equal(t, status, w.Code, w.Body.String())
			if status == http.StatusBadGateway {
				assert.Contains(t, w.Body.String(), "upstream fetch failed")
				assert.NotContains(t, w.Body.String(), "Sign in")
			} else {
				assert.Equal(t, body, w.Body.String())
			}
			assert.Equal(t, kind == kindServed, cachedAttempt(t, d, repo) != nil, "only a served layer is cached")

			var want []string
			if tc.today != kindError {
				want = append(want, today)
			}
			if tc.today != kindServed && tc.prefix != kindError {
				want = append(want, prefix)
			}
			assert.Equal(t, want, live.requests(), "today's request first; the image-name layout only when today's does not serve")
		})
	}
}

// hangUntil answers nothing until the request is canceled or stop closes. A
// request nobody cancels has its connection dropped after hangCap, so a
// missing bound fails the test instead of hanging it.
func hangUntil(stop <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-stop:
		case <-time.After(hangCap):
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}
}

const hangCap = 3 * time.Second

// The image-name layout gets no answer within its bound: it counts as no
// registry answer, and today's answer stands, in no more than the bound.
// Nothing is cached, and a group member answers as today's request did.
func TestServeGET_Attempts_PrefixAnswerTimeout(t *testing.T) {
	useUnguardedUpstream(t)
	const limit = 200 * time.Millisecond
	t.Cleanup(repoproxy.SetOCIPathPrefixAttemptTimeoutForTest(limit))
	prefix, today := attemptPaths()
	const todayMiss = `{"errors":[{"code":"BLOB_UNKNOWN","message":"today"}]}`
	stop := make(chan struct{})
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{today: registryMiss(todayMiss), prefix: hangUntil(stop)})
	t.Cleanup(func() { close(stop) })
	repo := attemptRepo(up.URL + "/rp")

	for _, member := range []bool{false, true} {
		t.Run(fmt.Sprintf("group member %v", member), func(t *testing.T) {
			d := makeDeps(repo)
			start := time.Now()
			w, c := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, member)
			elapsed := time.Since(start)
			assert.Equal(t, http.StatusNotFound, c.Writer.Status())
			if !member {
				assert.Equal(t, todayMiss, w.Body.String(), "today's answer, the base's")
			}
			assert.GreaterOrEqual(t, elapsed, limit, "the image-name layout had its bound")
			assert.Less(t, elapsed, limit+2*time.Second, "and not a moment more than the bound, give or take")
			assert.Nil(t, cachedAttempt(t, d, repo))
		})
	}
	assert.Equal(t, []string{today, prefix, today, prefix}, up.requests())
}

// The bound covers the wait for the answer's headers, not the body: a layer
// whose headers come in time is served and cached whole however long the body
// takes.
func TestServeGET_Attempts_TimeoutSparesServedBody(t *testing.T) {
	useUnguardedUpstream(t)
	const limit = 200 * time.Millisecond
	t.Cleanup(repoproxy.SetOCIPathPrefixAttemptTimeoutForTest(limit))
	prefix, today := attemptPaths()
	half := len(attemptLayer) / 2
	up := newAttemptUpstream(t, map[string]http.HandlerFunc{
		today: registryMiss(blobUnknown),
		prefix: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(attemptLayer)))
			_, _ = w.Write([]byte(attemptLayer[:half]))
			w.(http.Flusher).Flush()
			time.Sleep(3 * limit)
			_, _ = w.Write([]byte(attemptLayer[half:]))
		},
	})
	repo := attemptRepo(up.URL + "/rp")
	d := makeDeps(repo)

	w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, attemptLayer, w.Body.String(), "the whole body")
	asset := cachedAttempt(t, d, repo)
	require.NotNil(t, asset)
	assert.Equal(t, int64(len(attemptLayer)), asset.SizeBytes, "cached whole")
}

// A 200 from today's request that is no web page is served and cached as the
// base serves and caches it — no digest check, B64 — and the image-name layout
// never goes out (CA19, R-4).
func TestServeGET_Attempts_TodayNonHTML200Served(t *testing.T) {
	useUnguardedUpstream(t)
	prefix, today := attemptPaths()
	for ct, body := range map[string]string{"application/json": `{"catch":"all"}`, "text/plain": "catch-all"} {
		t.Run(ct, func(t *testing.T) {
			up := newAttemptUpstream(t, map[string]http.HandlerFunc{
				today: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", ct)
					_, _ = w.Write([]byte(body))
				},
				prefix: layer,
			})
			repo := attemptRepo(up.URL + "/rp")
			d := makeDeps(repo)
			w, _ := serveAttempt(t, d, repo, repoproxy.ServeOptions{Attempts: provisional(up.URL, nil)}, false)
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, body, w.Body.String())
			assert.NotNil(t, cachedAttempt(t, d, repo), "cached as the base caches it")
			assert.Equal(t, []string{today}, up.requests())

			// The same answer without the image-name layout: the base.
			base := newAttemptUpstream(t, map[string]http.HandlerFunc{today: up.routes[today]})
			baseRepo := attemptRepo(base.URL + "/rp")
			bw, _ := serveAttempt(t, makeDeps(baseRepo), baseRepo, repoproxy.ServeOptions{}, false)
			assert.Equal(t, bw.Code, w.Code)
			assert.Equal(t, bw.Body.String(), w.Body.String())
		})
	}
}
