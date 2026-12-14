package oci_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Referrers of a proxy whose remote_url path is the start of the image name:
// the same layout as its manifests, today's request first while that layout
// is provisional, and still never an absence made up from a failure.

func referrersTarget(image string) string {
	return "/v2/" + image + "/referrers/" + digest(pathPrefixManifest)
}

// requireEmptyIndex checks a 200 image index with no referrers.
func requireEmptyIndex(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var index struct {
		Manifests []json.RawMessage `json:"manifests"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &index))
	require.NotNil(t, index.Manifests)
	require.Empty(t, index.Manifests)
}

func TestReferrers_PathPrefix_Shape(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, _ := setupWithDeps(pathProxyRepo(gar.remote()))

	w := registryRequest(r, http.MethodGet, referrersTarget("img"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixIndex, w.Body.String())
	assert.Equal(t, []string{
		"GET " + gar.prefix + "/v2/",
		"GET " + gar.prefix + "/v2/img/referrers/" + digest(pathPrefixManifest),
		"GET /v2/" + gar.named("img") + "/referrers/" + digest(pathPrefixManifest),
	}, gar.requests(), "probe, today's request (a web page), then the image-name layout")
}

// A registry under the remote_url path, with nothing at <path>/v2/: today's
// request lists the referrers, the image-name layout never asked, and the
// layout is still undecided (CA19).
func TestReferrers_PathPrefix_ProvisionalFallsBackToToday(t *testing.T) {
	reg := newPathRegistry(t, &pathRegistry{prefix: freshPath("/rp"), image: "img", root: http.NotFound})
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))
	other := "GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/img/"

	w := registryRequest(r, http.MethodGet, referrersTarget("img"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, pathPrefixIndex, w.Body.String())
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/",
		"GET " + reg.prefix + "/v2/img/referrers/" + digest(pathPrefixManifest),
	}, reg.requests(), "one request, as the base makes, after the probe")
	for _, seen := range reg.requests() {
		assert.NotContains(t, seen, other)
	}

	// Still provisional: a missing manifest goes out as today's request and
	// then in the image-name layout (settled in front, it would go out once).
	reg.reset()
	require.Equal(t, http.StatusNotFound, registryRequest(r, http.MethodGet, "/v2/no/manifests/1").Code)
	assert.Equal(t, []string{
		"GET " + reg.prefix + "/v2/no/manifests/1",
		"GET /v2/" + strings.TrimPrefix(reg.prefix, "/") + "/no/manifests/1",
	}, reg.requests(), "still provisional after the referrers")
}

// GAR has no such image and today's request ends at a web page: the
// registry's 404 is the answer, an upstream without that subject, so the index
// is empty — not a 502 for the page (R13).
func TestReferrers_PathPrefix_GARMissIsEmptyIndex(t *testing.T) {
	page := newWebPage(t)
	gar := newGAR(t, page, false)
	r, _ := setupWithDeps(pathProxyRepo(gar.remote()))

	requireEmptyIndex(t, registryRequest(r, http.MethodGet, referrersTarget("other")))
	assert.Equal(t, []string{
		"GET " + gar.prefix + "/v2/",
		"GET " + gar.prefix + "/v2/other/referrers/" + digest(pathPrefixManifest),
		"GET /v2/" + gar.named("other") + "/referrers/" + digest(pathPrefixManifest),
	}, gar.requests(), "today's web page is no failure to look; the image-name layout's 404 is the answer")
}

// A refusal in the image-name layout is a refusal, whatever today's request
// ends at: never an empty index.
func TestReferrers_PathPrefix_RefusalIsNotEmpty(t *testing.T) {
	page := newWebPage(t)
	reg := newRootRegistry(t, &rootRegistry{
		prefix: freshPath("/proj") + "/repo",
		image:  "img",
		underPath: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, page.URL+"/landing", http.StatusFound)
		},
	})
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/"+reg.named("")) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"code":"DENIED","message":"denied"}]}`))
			return
		}
		reg.Config.Handler.ServeHTTP(w, r)
	}))
	defer denied.Close()
	// The same registry, behind a front that refuses the image-name layout.
	r, _ := setupWithDeps(pathProxyRepo(denied.URL + reg.prefix))

	w := registryRequest(r, http.MethodGet, referrersTarget("img"))
	requireUpstreamAuthRelayed(t, w, "DENIED", http.StatusForbidden)
}

// A transport failure in the image-name layout is reported without the
// remote_url's userinfo and without the raw *url.Error.
func TestReferrers_PathPrefix_FailureHidesUserinfo(t *testing.T) {
	prefix := freshPath("/proj") + "/repo"
	named := "/v2/" + strings.TrimPrefix(prefix, "/") + "/img/"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == named+"manifests/1":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(pathPrefixManifest))
		case strings.HasPrefix(r.URL.Path, named+"referrers/"):
			// The connection dies before any answer.
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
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
	w := registryRequest(r, http.MethodGet, referrersTarget("img"))
	require.Equal(t, http.StatusBadGateway, w.Code)
	assert.Equal(t, "UNKNOWN", dockerErrorCode(t, w.Body.String()))
	for _, leak := range []string{"ref-user", "ref-secret", `Get \"`, "***"} {
		assert.NotContains(t, w.Body.String(), leak)
	}
	require.NotEmpty(t, disp.events)
	last := disp.events[len(disp.events)-1]
	for _, field := range []string{"upstream", "error"} {
		assert.NotContains(t, fmt.Sprint(last.Asset[field]), "ref-user", field)
		assert.NotContains(t, fmt.Sprint(last.Asset[field]), "ref-secret", field)
	}
}

// A name with a dot segment never leaves when remote_url has a path (CA23).
func TestReferrers_PathPrefix_DotSegments(t *testing.T) {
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
				w := registryRequest(r, http.MethodGet, referrersTarget(name))
				assert.GreaterOrEqual(t, w.Code, 400, name)
				assert.Less(t, w.Code, 500, "%s: a client error: %s", name, w.Body.String())
			}
			assert.Empty(t, reg.requests(), "nothing leaves")
		})
	}
}
