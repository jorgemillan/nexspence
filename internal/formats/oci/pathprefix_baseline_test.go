package oci_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
)

// These tests pin what a Docker proxy asks its upstream for when remote_url
// has no path, or a path the upstream serves its /v2/ API under (Artifactory's
// path method, Nexus /repository/<repo>/, nginx in front of a registry). Those
// configurations work today, and how they reach the upstream must not change
// when the proxy learns to read a remote_url path as the start of the image
// name, the way Google Artifact Registry lays its paths out.
//
// A proxy is allowed one request to <path>/v2/ to learn which layout the
// upstream uses; every other request is pinned.

const (
	pathPrefixManifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[],"annotations":{"layout":"path"}}`
	pathPrefixLayer    = "a layer served under a remote_url path"
	pathPrefixIndex    = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`

	pathRegistryUser     = "path-user"
	pathRegistryPassword = "path-password"
	pathRegistryToken    = "path-token"
)

// registryAuth is how the fake registry wants its image routes authenticated.
type registryAuth int

const (
	authNone registryAuth = iota
	// authBearer answers 401 with a Bearer challenge whose realm is on the
	// registry's own host, and serves a request that carries its token.
	authBearer
	// authBasic answers 401 with a Basic challenge, and serves a request that
	// carries the proxy's remote_username and remote_password.
	authBasic
)

// pathRegistry is a fake registry that serves one image under a path of its
// host. It records every request it gets, the token endpoint included, as
// "METHOD /path" or "token <scope>".
type pathRegistry struct {
	*httptest.Server
	prefix string
	image  string
	auth   registryAuth
	// challengeScope puts the pull scope in the Bearer challenge of an image
	// route, as Artifactory does. Without it the proxy works the scope out on
	// its own.
	challengeScope bool
	// root answers <prefix>/v2/. Nil answers like a registry: the auth check,
	// then 200 with Docker-Distribution-API-Version.
	root http.HandlerFunc

	mu   sync.Mutex
	seen []string
}

func newPathRegistry(t *testing.T, reg *pathRegistry) *pathRegistry {
	t.Helper()
	reg.Server = httptest.NewServer(http.HandlerFunc(reg.serve))
	t.Cleanup(reg.Close)
	return reg
}

// remote is the remote_url a proxy of this registry is configured with.
func (reg *pathRegistry) remote() string { return reg.URL + reg.prefix }

func (reg *pathRegistry) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == reg.prefix+"/token" {
		reg.record("token " + r.URL.Query().Get("scope"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"` + pathRegistryToken + `"}`))
		return
	}
	reg.record(r.Method + " " + r.URL.Path)
	if r.URL.Path == reg.prefix+"/v2/" {
		if reg.root != nil {
			reg.root(w, r)
			return
		}
		if !reg.authorized(w, r, "") {
			return
		}
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		w.WriteHeader(http.StatusOK)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, reg.prefix+"/v2/")
	if !ok {
		// Like the web server in front of a registry mounted under a path:
		// nothing outside that path is a registry route.
		http.NotFound(w, r)
		return
	}
	if !reg.authorized(w, r, hubScope("/v2/"+rest)) {
		return
	}
	switch rest {
	case reg.image + "/manifests/1", reg.image + "/manifests/2", reg.image + "/manifests/" + digest(pathPrefixManifest):
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", digest(pathPrefixManifest))
		_, _ = w.Write([]byte(pathPrefixManifest))
	case reg.image + "/blobs/" + digest(pathPrefixLayer):
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(pathPrefixLayer))
	case reg.image + "/referrers/" + digest(pathPrefixManifest):
		w.Header().Set("Content-Type", proxyOCIIndexType)
		_, _ = w.Write([]byte(pathPrefixIndex))
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`))
	}
}

// authorized checks the request against the registry's auth, and answers the
// challenge when it fails. scope is the pull scope of an image route; empty
// for the API root.
func (reg *pathRegistry) authorized(w http.ResponseWriter, r *http.Request, scope string) bool {
	switch reg.auth {
	case authNone:
		return true
	case authBearer:
		if r.Header.Get("Authorization") == "Bearer "+pathRegistryToken {
			return true
		}
		challenge := `Bearer realm="` + reg.URL + reg.prefix + `/token",service="path-registry"`
		if reg.challengeScope && scope != "" {
			challenge += `,scope="` + scope + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
	case authBasic:
		if user, password, ok := r.BasicAuth(); ok && user == pathRegistryUser && password == pathRegistryPassword {
			return true
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="path-registry"`)
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`))
	return false
}

func (reg *pathRegistry) record(entry string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.seen = append(reg.seen, entry)
}

// requests returns what the registry was asked for since the last reset.
func (reg *pathRegistry) requests() []string {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return append([]string(nil), reg.seen...)
}

func (reg *pathRegistry) reset() {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.seen = nil
}

// pathRuns numbers the remote_url paths these tests use. What a proxy learns
// about an upstream's layout may be remembered per remote_url for the life of
// the process, and httptest hands out ports again, so every run takes a path
// of its own and starts from a proxy that has never seen it.
var pathRuns atomic.Int64

func freshPath(path string) string {
	return fmt.Sprintf("%s-%d", path, pathRuns.Add(1))
}

func pathProxyRepo(remote string) *domain.Repository {
	return &domain.Repository{
		ID: "proxy", Name: "proxy", Format: domain.FormatDocker, Type: domain.TypeProxy,
		ProxyConfig: map[string]any{"remote_url": remote},
	}
}

func withRemoteCredentials(repo *domain.Repository) *domain.Repository {
	repo.ProxyConfig["remote_username"] = pathRegistryUser
	repo.ProxyConfig[domain.RemotePasswordKey] = pathRegistryPassword
	return repo
}

// registryRequest sends one request to the proxy repository the way a registry
// client would.
func registryRequest(r *gin.Engine, method, path string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if method == http.MethodPut || method == http.MethodPost || method == http.MethodPatch {
		body = strings.NewReader(pathPrefixManifest)
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, "/repository/proxy"+path, body)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// fetchedUnder returns the requests made for a route, with the token request
// in between when the registry asked for one.
func fetchedUnder(route string, scope string) []string {
	if scope == "" {
		return []string{"GET " + route}
	}
	return []string{"GET " + route, "token " + scope, "GET " + route}
}

// withoutLayoutCheck drops the requests to <prefix>/v2/ and reports how many
// there were.
func withoutLayoutCheck(seen []string, prefix string) ([]string, int) {
	var out []string
	checks := 0
	for _, s := range seen {
		if s == "GET "+prefix+"/v2/" {
			checks++
			continue
		}
		out = append(out, s)
	}
	return out, checks
}

// A remote_url without a path — with or without its trailing slash — reaches
// the upstream exactly as it does today: no request to the API root, the image
// routes under /v2/<name>/, and the pull scope worked out from that route.
func TestProxyWithoutPath_UpstreamRequestsUnchanged(t *testing.T) {
	const image = "team/img"
	const scope = "repository:" + image + ":pull"
	manifestDigest := digest(pathPrefixManifest)
	for _, trailing := range []string{"", "/"} {
		t.Run(fmt.Sprintf("remote_url=host%s", trailing), func(t *testing.T) {
			reg := newPathRegistry(t, &pathRegistry{image: image, auth: authBearer})
			r, _ := setupWithDeps(pathProxyRepo(reg.URL + trailing))

			steps := []struct {
				name  string
				route string
				body  string
			}{
				{"manifest by digest", "/manifests/" + manifestDigest, pathPrefixManifest},
				{"manifest by tag", "/manifests/1", pathPrefixManifest},
				{"blob", "/blobs/" + digest(pathPrefixLayer), pathPrefixLayer},
				{"referrers", "/referrers/" + manifestDigest, pathPrefixIndex},
			}
			for _, step := range steps {
				reg.reset()
				w := registryRequest(r, http.MethodGet, "/v2/"+image+step.route)
				require.Equal(t, http.StatusOK, w.Code, "%s: %s", step.name, w.Body.String())
				require.Equal(t, step.body, w.Body.String(), step.name)
				got := reg.requests()
				require.NotContains(t, got, "GET /v2/", "%s: a proxy without a path never asks the API root", step.name)
				require.Equal(t, fetchedUnder("/v2/"+image+step.route, scope), got, step.name)
			}
		})
	}
}

// A registry that serves its /v2/ API under the remote_url path is asked for
// the same routes, with the same pull scope, as today.
func TestProxyPathUnderRegistry_RequestsLikeBase(t *testing.T) {
	const image = "team/img"
	const scope = "repository:" + image + ":pull"
	cases := []struct {
		name string
		reg  *pathRegistry
		// creds configures remote_username and remote_password on the proxy.
		creds bool
		// tokenScope is the scope of the token request each route costs; empty
		// when the registry asks for none.
		tokenScope string
	}{
		{
			name: "nginx sub-path",
			reg:  &pathRegistry{prefix: freshPath("/sub"), image: image},
		},
		{
			name:       "Artifactory path method",
			reg:        &pathRegistry{prefix: freshPath("/artifactory/api/docker/r"), image: image, auth: authBearer, challengeScope: true},
			tokenScope: scope,
		},
		{
			name:  "Nexus repository path",
			reg:   &pathRegistry{prefix: freshPath("/repository/r"), image: image, auth: authBasic},
			creds: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := newPathRegistry(t, tc.reg)
			repo := pathProxyRepo(reg.remote())
			if tc.creds {
				withRemoteCredentials(repo)
			}
			r, _ := setupWithDeps(repo)

			layoutChecks := 0
			steps := []struct {
				name  string
				route string
				body  string
			}{
				{"manifest by tag", "/manifests/1", pathPrefixManifest},
				{"blob", "/blobs/" + digest(pathPrefixLayer), pathPrefixLayer},
			}
			for _, step := range steps {
				reg.reset()
				w := registryRequest(r, http.MethodGet, "/v2/"+image+step.route)
				require.Equal(t, http.StatusOK, w.Code, "%s: %s", step.name, w.Body.String())
				require.Equal(t, step.body, w.Body.String(), step.name)
				got, checks := withoutLayoutCheck(reg.requests(), reg.prefix)
				layoutChecks += checks
				require.Equal(t, fetchedUnder(reg.prefix+"/v2/"+image+step.route, tc.tokenScope), got, step.name)
			}
			require.LessOrEqual(t, layoutChecks, 1, "the API root is asked at most once")
		})
	}
}

// Three upstreams that serve images under the remote_url path but do not
// answer <path>/v2/ like a registry: a 200 without the API version header, a
// reverse proxy that only forwards image routes, and a 403 on the root. They
// serve today and keep serving, and at most one request is spent on the other
// layout, before the first manifest is served.
func TestProxyPathCompat_UnrecognizedRegistryStillServes(t *testing.T) {
	const image = "img"
	cases := []struct {
		name  string
		path  string
		root  http.HandlerFunc
		auth  registryAuth
		creds bool
	}{
		{
			name: "200 without the API version header",
			path: "/json",
			root: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			},
		},
		{
			name: "reverse proxy of image routes only",
			path: "/rp",
			root: http.NotFound,
		},
		{
			name:  "403 on the API root",
			path:  "/acl",
			root:  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			auth:  authBasic,
			creds: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := newPathRegistry(t, &pathRegistry{prefix: freshPath(tc.path), image: image, auth: tc.auth, root: tc.root})
			repo := pathProxyRepo(reg.remote())
			if tc.creds {
				withRemoteCredentials(repo)
			}
			r, _ := setupWithDeps(repo)

			steps := []struct {
				route string
				body  string
			}{
				{"/manifests/1", pathPrefixManifest},
				{"/blobs/" + digest(pathPrefixLayer), pathPrefixLayer},
				{"/manifests/2", pathPrefixManifest},
			}
			for _, step := range steps {
				w := registryRequest(r, http.MethodGet, "/v2/"+image+step.route)
				require.Equal(t, http.StatusOK, w.Code, "%s: %s", step.route, w.Body.String())
				require.Equal(t, step.body, w.Body.String(), step.route)
			}

			seen := reg.requests()
			others := requireOnlyRegistryLayouts(t, seen, reg.prefix)
			first := indexOf(seen, "GET "+reg.prefix+"/v2/"+image+"/manifests/1")
			require.GreaterOrEqual(t, first, 0, "the first manifest is fetched under the remote_url path: %v", seen)
			require.LessOrEqual(t, len(others), 1, "at most one request under the other layout: %v", seen)
			for _, i := range others {
				require.Less(t, i, first, "the other layout is only tried before the first manifest is served: %v", seen)
			}
			for _, s := range seen[first:] {
				require.True(t, strings.HasPrefix(s, "GET "+reg.prefix+"/v2/"), "after the first manifest, only the remote_url path: %v", seen)
			}
		})
	}

	t.Run("blob by digest before any manifest, 403 on the API root", func(t *testing.T) {
		reg := newPathRegistry(t, &pathRegistry{
			prefix: freshPath("/acl"), image: image, auth: authBasic,
			root: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		})
		r, _ := setupWithDeps(withRemoteCredentials(pathProxyRepo(reg.remote())))

		w := registryRequest(r, http.MethodGet, "/v2/"+image+"/blobs/"+digest(pathPrefixLayer))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, pathPrefixLayer, w.Body.String())

		seen := reg.requests()
		others := requireOnlyRegistryLayouts(t, seen, reg.prefix)
		require.LessOrEqual(t, len(others), 1, "at most one request under the other layout: %v", seen)
	})
}

// requireOnlyRegistryLayouts checks that every request went to one of the two
// layouts a remote_url path can mean — <path>/v2/... or /v2/<path>/... — and
// returns the positions of those under the second one.
func requireOnlyRegistryLayouts(t *testing.T, seen []string, prefix string) []int {
	t.Helper()
	under := "GET " + prefix + "/v2/"
	other := "GET /v2/" + strings.TrimPrefix(prefix, "/") + "/"
	var others []int
	for i, s := range seen {
		switch {
		case strings.HasPrefix(s, under):
		case strings.HasPrefix(s, other):
			others = append(others, i)
		default:
			t.Fatalf("request outside both layouts: %q in %v", s, seen)
		}
	}
	return others
}

func indexOf(seen []string, entry string) int {
	for i, s := range seen {
		if s == entry {
			return i
		}
	}
	return -1
}

// A proxy without a path pulling a long name — the way a Google Artifact
// Registry project is mirrored today, with the project and repository in the
// image name — asks the upstream for exactly that name.
func TestProxyLongNameWorkaroundUnchanged(t *testing.T) {
	const image = "path-proj/path-repo/img"
	reg := newPathRegistry(t, &pathRegistry{image: image})
	r, _ := setupWithDeps(pathProxyRepo(reg.URL))

	steps := []struct {
		route string
		body  string
	}{
		{"/manifests/1", pathPrefixManifest},
		{"/blobs/" + digest(pathPrefixLayer), pathPrefixLayer},
	}
	for _, step := range steps {
		reg.reset()
		w := registryRequest(r, http.MethodGet, "/v2/"+image+step.route)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", step.route, w.Body.String())
		require.Equal(t, step.body, w.Body.String(), step.route)
		require.Equal(t, fetchedUnder("/v2/"+image+step.route, ""), reg.requests(), step.route)
	}
}

// A proxy with a path is read-only like any other: every write is refused
// before anything reaches the upstream, the API root included.
func TestProxyPath_WritesRejected(t *testing.T) {
	reg := newPathRegistry(t, &pathRegistry{prefix: freshPath("/writes/repo"), image: "img"})
	r, _ := setupWithDeps(pathProxyRepo(reg.remote()))

	targets := []string{
		"/v2/img/manifests/1",
		"/v2/img/blobs/" + digest(pathPrefixLayer),
	}
	for _, target := range targets {
		for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodPatch, http.MethodDelete} {
			w := registryRequest(r, method, target)
			require.Equal(t, http.StatusMethodNotAllowed, w.Code, "%s %s: %s", method, target, w.Body.String())
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodPut} {
		target := "/v2/img/blobs/uploads/"
		if method != http.MethodPost {
			target += "some-upload"
		}
		w := registryRequest(r, method, target)
		require.Equal(t, http.StatusMethodNotAllowed, w.Code, "%s %s: %s", method, target, w.Body.String())
	}
	require.Empty(t, reg.requests(), "a refused write never reaches the upstream")
}

// An upstream without a path that refuses or fails reaches the client as it
// does today: the same status, body and challenge for a manifest and a blob.
func TestProxyWithoutPath_UpstreamErrorsRelayed(t *testing.T) {
	const image = "team/img"
	const unauthorized = `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`
	const denied = `{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}`
	cases := []struct {
		name string
		// answer is the upstream's answer to every image route; base is the
		// upstream URL, for a challenge that names its realm.
		answer    func(w http.ResponseWriter, base string)
		status    int
		body      string
		challenge func(base string) string
	}{
		{
			name: "401 without a challenge",
			answer: func(w http.ResponseWriter, _ string) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(unauthorized))
			},
			status:    http.StatusUnauthorized,
			body:      unauthorized,
			challenge: func(string) string { return "" },
		},
		{
			name: "401 with a Basic challenge",
			answer: func(w http.ResponseWriter, _ string) {
				w.Header().Set("WWW-Authenticate", `Basic realm="path-registry"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(unauthorized))
			},
			status:    http.StatusUnauthorized,
			body:      unauthorized,
			challenge: func(string) string { return `Basic realm="path-registry"` },
		},
		{
			name: "401 with a Bearer challenge the token does not satisfy",
			answer: func(w http.ResponseWriter, base string) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+base+`/token",service="path-registry",error="insufficient_scope"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(unauthorized))
			},
			status: http.StatusUnauthorized,
			body:   unauthorized,
			challenge: func(base string) string {
				return `Bearer realm="` + base + `/token",service="path-registry",error="insufficient_scope"`
			},
		},
		{
			name: "403",
			answer: func(w http.ResponseWriter, _ string) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(denied))
			},
			status:    http.StatusForbidden,
			body:      denied,
			challenge: func(string) string { return "" },
		},
		{
			name: "500",
			answer: func(w http.ResponseWriter, _ string) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("upstream failure"))
			},
			status:    http.StatusInternalServerError,
			body:      "upstream failure",
			challenge: func(string) string { return "" },
		},
	}
	routes := []string{"/manifests/1", "/blobs/" + digest(pathPrefixLayer)}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			var up *httptest.Server
			up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.URL.Path)
				mu.Unlock()
				if r.URL.Path == "/token" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"token":"` + pathRegistryToken + `"}`))
					return
				}
				tc.answer(w, up.URL)
			}))
			defer up.Close()
			r, _ := setupWithDeps(pathProxyRepo(up.URL))

			for _, route := range routes {
				w := registryRequest(r, http.MethodGet, "/v2/"+image+route)
				require.Equal(t, tc.status, w.Code, route)
				require.Equal(t, tc.body, w.Body.String(), route)
				require.Equal(t, tc.challenge(up.URL), w.Header().Get("WWW-Authenticate"), route)
			}
			mu.Lock()
			defer mu.Unlock()
			require.NotContains(t, seen, "/v2/", "a proxy without a path never asks the API root")
		})
	}

	t.Run("upstream down", func(t *testing.T) {
		down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		down.Close()
		r, _ := setupWithDeps(pathProxyRepo(down.URL))

		manifest := registryRequest(r, http.MethodGet, "/v2/"+image+"/manifests/1")
		require.Equal(t, http.StatusBadGateway, manifest.Code)
		require.Equal(t, "UNKNOWN", dockerErrorCode(t, manifest.Body.String()))
		require.Contains(t, manifest.Body.String(), "fetch manifest: ")
		require.Empty(t, manifest.Header().Get("WWW-Authenticate"))

		blob := registryRequest(r, http.MethodGet, "/v2/"+image+"/blobs/"+digest(pathPrefixLayer))
		require.Equal(t, http.StatusBadGateway, blob.Code)
		require.Contains(t, blob.Body.String(), `"error":"upstream fetch failed: `)
		require.Empty(t, blob.Header().Get("WWW-Authenticate"))
	})
}
