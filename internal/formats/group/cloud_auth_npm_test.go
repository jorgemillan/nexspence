package group_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/group"
	"github.com/nexspence-oss/nexspence/internal/formats/npm"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// An npm group with a gcp proxy member. The tarball is an artifact: a member
// that cannot authenticate, or whose upstream refuses it with a good token,
// is skipped (R20, CA34). The packument is a merged index that is not strict,
// so a member that fails is left out of it; the search is strict, so the
// failure of any member is the group's answer.

const (
	npmGARHost   = "europe-west1-npm.pkg.dev"
	npmGARRemote = "https://" + npmGARHost + "/t52-proj/t52-npm"
	npmTarball   = "/t52-pkg/-/t52-pkg-1.0.0.tgz"
	npmPackument = "/t52-pkg"
)

func npmPackumentOf(version, tarball string) string {
	return `{"name":"t52-pkg","dist-tags":{"latest":"` + version + `"},"versions":{"` + version +
		`":{"name":"t52-pkg","version":"` + version + `","dist":{"tarball":"` + tarball + `"}}}}`
}

// npmGAR answers like Artifact Registry for npmGARHost and hands every other
// host to the default transport. It takes Basic oauth2accesstoken:<token>;
// with it, tarballStatus (when set) refuses the tarball, and the packument
// (version 1.0.0) is always served.
type npmGAR struct {
	mu            sync.Mutex
	hops          int
	tarballStatus int
}

func (g *npmGAR) requests() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hops
}

func (g *npmGAR) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != npmGARHost {
		return http.DefaultTransport.RoundTrip(req)
	}
	g.mu.Lock()
	g.hops++
	status := g.tarballStatus
	g.mu.Unlock()

	user, pass, ok := req.BasicAuth()
	if !ok || user != "oauth2accesstoken" || !strings.HasPrefix(pass, "t52-tok-") {
		return grpReply(req, http.StatusUnauthorized, nil, ""), nil
	}
	if strings.HasSuffix(req.URL.Path, ".tgz") {
		if status != 0 {
			return grpReply(req, status, nil, "refused"), nil
		}
		return grpReply(req, http.StatusOK, nil, "GAR TARBALL"), nil
	}
	return grpReply(req, http.StatusOK, http.Header{"Content-Type": {"application/json"}},
		npmPackumentOf("1.0.0", npmGARRemote+npmTarball)), nil
}

// npmCentral is a plain upstream that holds the tarball, version 2.0.0 in its
// packument, and a search result.
func npmCentral(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".tgz"):
			_, _ = w.Write([]byte("CENTRAL TARBALL"))
		case r.URL.Path == "/-/v1/search":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"objects":[{"package":{"name":"t52-pkg","version":"2.0.0"}}],"total":1,"time":"now"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(npmPackumentOf("2.0.0", "http://central.invalid"+npmTarball)))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// useNPMGAR turns on the GCP provider for *.pkg.dev and routes the GAR host to
// a fresh npmGAR.
func useNPMGAR(t *testing.T) *npmGAR {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	gar := &npmGAR{}
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{Transport: gar}
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })
	return gar
}

func npmProxyMember(name, remote string) *domain.Repository {
	return &domain.Repository{
		ID: name, Name: name, Format: "npm", Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": remote},
	}
}

func npmGCPMember(name string) *domain.Repository {
	m := npmProxyMember(name, npmGARRemote)
	m.ProxyConfig["remote_auth"] = "gcp"
	return m
}

// npmGroupOf builds an npm group whose members are the given repositories.
func npmGroupOf(t *testing.T, groupName string, members ...*domain.Repository) *gin.Engine {
	t.Helper()
	names := make([]any, 0, len(members))
	for _, m := range members {
		names = append(names, m.Name)
	}
	g := &domain.Repository{
		ID: "grp-" + groupName, Name: groupName, Format: "npm",
		Type: domain.TypeGroup, Online: true,
		FormatConfig: map[string]any{"member_names": names},
	}
	repoRepo := testutil.NewRepoRepo(append(members, g)...)
	d := formats.Deps{
		Repos: repoRepo, Blobs: testutil.NewBlobStoreRepo(), Components: testutil.NewComponentRepo(),
		Assets: testutil.NewAssetRepo(), BlobStore: testutil.NewBlobStore(),
		BaseURL: "http://localhost:8080", RoutingRules: testutil.NewRoutingRuleRepo(),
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

// CA34: the token is good, the packument is served and the tarball refused.
func TestCloudAuth_NPMGroupValidTokenUpstreamRefusal(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			gar := useNPMGAR(t)
			gar.tarballStatus = status
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
			central := npmCentral(t)

			r := npmGroupOf(t, "t52-npm-grp", npmGCPMember("gcp"), npmProxyMember("central", central))
			w := doReq(r, http.MethodGet, "/repository/t52-npm-grp"+npmTarball, "")
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, "CENTRAL TARBALL", w.Body.String())
			assert.Equal(t, "central", w.Header().Get("X-Nexspence-Source"))

			packument := doReq(r, http.MethodGet, "/repository/t52-npm-grp"+npmPackument, "")
			require.Equal(t, http.StatusOK, packument.Code, packument.Body.String())
			assert.Contains(t, packument.Body.String(), `"1.0.0"`, "the gcp member's versions are merged")
			assert.Contains(t, packument.Body.String(), `"2.0.0"`, "central's versions are merged")
			assert.Equal(t, "gcp,central", packument.Header().Get("X-Nexspence-Source"))

			alone := npmGroupOf(t, "t52-npm-gcp", npmGCPMember("gcp"))
			w = doReq(alone, http.MethodGet, "/repository/t52-npm-gcp"+npmTarball, "")
			require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), fmt.Sprintf(`member \"gcp\" could not answer: its upstream answered %d`, status))

			for _, b := range []string{w.Body.String(), packument.Body.String()} {
				assert.NotContains(t, b, "t52-tok-")
			}
			assert.Positive(t, gar.requests())
		})
	}
}

// R20: a gcp member that cannot authenticate is skipped for the tarball.
func TestCloudAuth_NPMGroupSkipsMemberThatCannotAuthenticate(t *testing.T) {
	gar := useNPMGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	central := npmCentral(t)
	r := npmGroupOf(t, "t52-npm-grp", npmGCPMember("gcp-roto"), npmProxyMember("central", central))

	w := doReq(r, http.MethodGet, "/repository/t52-npm-grp"+npmTarball, "")

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "CENTRAL TARBALL", w.Body.String())
	assert.Equal(t, "central", w.Header().Get("X-Nexspence-Source"))
	assert.Zero(t, gar.requests())
}

// R20: the search is a strict index — a listing must never be quietly short —
// so the gcp member's fixed 502 is relayed as the group's answer.
func TestCloudAuth_NPMGroupStrictSearchStaysFatal(t *testing.T) {
	gar := useNPMGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	central := npmCentral(t)
	r := npmGroupOf(t, "t52-npm-grp", npmGCPMember("gcp-roto"), npmProxyMember("central", central))

	w := doReq(r, http.MethodGet, "/repository/t52-npm-grp/-/v1/search?text=t52", "")

	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String())
	assert.Equal(t, "gcp-roto", w.Header().Get("X-Nexspence-Source"))
	assert.Zero(t, gar.requests())
}
