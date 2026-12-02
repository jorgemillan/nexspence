package group_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/group"
	"github.com/nexspence-oss/nexspence/internal/formats/npm"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// An npm group whose proxy member's remote_url carries a path prefix —
// Artifact Registry's https://REGION-npm.pkg.dev/PROJECT/REPO. The member
// advertises its tarballs without that prefix, the group re-points them at
// itself, and an install through the group pulls them through the member.

const npmPrefix = "/t53-proj/t53-npm"

// prefixedNpmUpstream serves one package under npmPrefix and, like a real
// registry, answers 404 to any other path — the prefix twice included. It
// records the request URI of every request.
func prefixedNpmUpstream(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var uris []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.RequestURI)
		mu.Unlock()
		switch r.RequestURI {
		case npmPrefix + "/t53-pkg":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"t53-pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"t53-pkg","version":"1.0.0","dist":{"tarball":"%s%s/t53-pkg/-/t53-pkg-1.0.0.tgz"}}}}`, srv.URL, npmPrefix)
		case npmPrefix + "/t53-pkg/-/t53-pkg-1.0.0.tgz":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("t53-pkg upstream bytes"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), uris...)
	}
}

// buildMixedNpmGroupEngine builds a group of one hosted and one proxy npm
// member, the proxy on remoteURL.
func buildMixedNpmGroupEngine(t *testing.T, groupName, proxyName, remoteURL string) *gin.Engine {
	t.Helper()

	hosted := testutil.SimpleRepo(hostedName(groupName), "npm")
	proxy := &domain.Repository{
		ID: "repo-" + proxyName, Name: proxyName, Format: "npm",
		Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": remoteURL},
	}
	groupRepo := &domain.Repository{
		ID: "repo-" + groupName, Name: groupName, Format: "npm",
		Type: domain.TypeGroup, Online: true,
		FormatConfig: map[string]any{
			"member_names": []any{hosted.Name, proxy.Name},
		},
	}

	repoRepo := testutil.NewRepoRepo(hosted, proxy, groupRepo)
	d := formats.Deps{
		Repos:      repoRepo,
		Blobs:      testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(),
		Assets:     testutil.NewAssetRepo(),
		BlobStore:  testutil.NewBlobStore(),
		BaseURL:    "http://localhost:8080",
	}
	npmH := npm.New(d)
	groupH := group.New(d, map[string]formats.FormatHandler{"npm": npmH})

	r := gin.New()
	r.Any("/repository/:repoName/*path", func(c *gin.Context) {
		repo, _ := repoRepo.Get(c.Request.Context(), c.Param("repoName"))
		if repo != nil && repo.Type == domain.TypeGroup {
			groupH.ServeHTTP(c)
			return
		}
		npmH.ServeHTTP(c)
	})
	return r
}

// putNpmTo publishes pkg@version with content as its tarball.
func putNpmTo(t *testing.T, r *gin.Engine, repo, pkg, version, content string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"name":      pkg,
		"dist-tags": map[string]string{"latest": version},
		"versions":  map[string]any{version: map[string]any{"name": pkg, "version": version}},
		"_attachments": map[string]any{
			pkg + "-" + version + ".tgz": map[string]any{
				"data":         base64.StdEncoding.EncodeToString([]byte(content)),
				"content_type": "application/octet-stream",
				"length":       len(content),
			},
		},
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/repository/"+repo+"/"+pkg, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
}

// groupTarball reads the dist.tarball of version 1.0.0 the group advertises.
func groupTarball(t *testing.T, r *gin.Engine, groupName, pkg string) string {
	t.Helper()
	w := get(r, "/repository/"+groupName+"/"+pkg)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var doc struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
	return doc.Versions["1.0.0"].Dist.Tarball
}

// A package of the prefixed proxy member installs through the group, and so
// does one of the hosted member.
func TestGroupMerge_NpmProxyWithPathPrefix(t *testing.T) {
	srv, received := prefixedNpmUpstream(t)
	r := buildMixedNpmGroupEngine(t, "npfx", "npfx-proxy", srv.URL+npmPrefix)
	putNpmTo(t, r, "npfx-hosted", "hosted-pkg", "1.0.0", "hosted-pkg bytes")

	for _, tc := range []struct{ pkg, file, want string }{
		{"t53-pkg", "t53-pkg/-/t53-pkg-1.0.0.tgz", "t53-pkg upstream bytes"},
		{"hosted-pkg", "hosted-pkg/-/hosted-pkg-1.0.0.tgz", "hosted-pkg bytes"},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			tarball := groupTarball(t, r, "npfx", tc.pkg)
			assert.Equal(t, "http://localhost:8080/repository/npfx/"+tc.file, tarball)

			w := get(r, strings.TrimPrefix(tarball, "http://localhost:8080"))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, tc.want, w.Body.String())
		})
	}

	for _, uri := range received() {
		assert.NotContains(t, uri, npmPrefix+npmPrefix, "the upstream saw its prefix twice")
	}
}
