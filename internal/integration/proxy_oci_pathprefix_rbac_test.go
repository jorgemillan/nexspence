//go:build integration

package integration

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Docker proxy whose remote_url has a path decides who may read before it
// works out its upstream's layout. Every refused read — referrers and HEAD
// included, by the short and the long /v2/repository/ route, for an anonymous
// caller, a user of another team and a user whose content selector does not
// cover the name — reaches the upstream in no way, the layout probe included.
// A selector is judged on the name the client asked for: the remote_url path
// neither widens nor narrows it.
func TestProxyOCI_PathPrefix_RefusedReadsNeverLeave(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	requests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}

	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	prefix := "t54-proj/t54-repo-" + run
	proxy := "oci-pfx-rbac-" + run
	other := "oci-pfx-other-" + run
	admin := login(t, "admin", "admin123")
	createProxyRepo(t, "docker", proxy, up.URL+"/"+prefix)
	createDockerHosted(t, other, admin)

	otherTeam := selectorUser(t, admin, "oci-pfx-team-"+run, `repository == "`+other+`"`, "read", "browse")
	// A selector written on the short name, and one written on the upstream's
	// full name.
	short := selectorUser(t, admin, "oci-pfx-short-"+run,
		`repository == "`+proxy+`" && path.startsWith("/allowed/")`, "read", "browse")
	full := selectorUser(t, admin, "oci-pfx-full-"+run,
		`repository == "`+proxy+`" && path.startsWith("/`+prefix+`/allowed/")`, "read", "browse")

	do := func(method, path, token string) int {
		t.Helper()
		req, err := http.NewRequest(method, server(t).URL+path, nil)
		require.NoError(t, err)
		req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	reads := func(name string) [][2]string {
		var out [][2]string
		for _, route := range []string{"/v2/" + proxy + "/", "/v2/repository/" + proxy + "/"} {
			for _, ref := range []string{"manifests/1.0", "manifests/" + digest, "blobs/" + digest} {
				out = append(out, [2]string{http.MethodGet, route + name + "/" + ref}, [2]string{http.MethodHead, route + name + "/" + ref})
			}
			out = append(out, [2]string{http.MethodGet, route + name + "/referrers/" + digest})
		}
		return out
	}

	refused := []struct {
		who, token string
		names      []string
		status     int
	}{
		{"anonymous", "", []string{"app", "allowed/app", prefix + "/allowed/app"}, http.StatusUnauthorized},
		{"another team", otherTeam, []string{"app", "allowed/app", prefix + "/allowed/app"}, http.StatusForbidden},
		// The upstream's full name does not reach past a short-name selector.
		{"short-name selector", short, []string{"app", "other/app", prefix + "/allowed/app", prefix + "/other/app"}, http.StatusForbidden},
		// The short name does not reach into a full-name selector.
		{"full-name selector", full, []string{"app", "allowed/app", "other/app", prefix + "/other/app"}, http.StatusForbidden},
	}
	for _, r := range refused {
		for _, name := range r.names {
			for _, read := range reads(name) {
				assert.Equal(t, r.status, do(read[0], read[1], r.token), "%s: %s %s", r.who, read[0], read[1])
			}
		}
	}
	assert.Empty(t, requests(), "a refused read reaches the upstream in no way, the layout probe included")

	// The selectors do grant what they cover, and only that goes upstream.
	for _, allowed := range []struct{ token, name string }{{short, "allowed/app"}, {full, prefix + "/allowed/app"}} {
		for _, route := range []string{"/v2/" + proxy + "/", "/v2/repository/" + proxy + "/"} {
			path := route + allowed.name + "/manifests/1.0"
			assert.Equal(t, http.StatusNotFound, do(http.MethodGet, path, allowed.token), "upstream's miss: %s", path)
		}
	}
	assert.Contains(t, requests(), "GET /"+prefix+"/v2/", "an allowed read probes the layout")
}
