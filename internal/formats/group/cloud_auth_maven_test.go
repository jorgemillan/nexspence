package group_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/group"
	"github.com/nexspence-oss/nexspence/internal/formats/maven"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/repository"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// A maven group with a gcp proxy member. A member that cannot authenticate is
// skipped like a Basic mirror whose upstream fails (#848); a member whose
// token is good but whose upstream refuses the artifact is #848's failure
// itself, with nothing of the cloud credential in it (CA34). When nothing
// serves, the first failure decides the answer.

const (
	mvnGARHost   = "europe-west1-maven.pkg.dev"
	mvnGARRemote = "https://" + mvnGARHost + "/t52-proj/t52-maven"
	mvnJar       = "/com/acme/lib/1.0/lib-1.0.jar"
	mvnPom       = "/com/acme/lib/1.0/lib-1.0.pom"
	mvnMetadata  = "/com/acme/lib/maven-metadata.xml"
)

// mvnGAR answers like Artifact Registry for mvnGARHost and hands every other
// host to the default transport. It takes Basic oauth2accesstoken:<token>;
// with it, contentStatus (when set) refuses the jar and the pom, and anything
// else is served.
type mvnGAR struct {
	mu            sync.Mutex
	hops          int
	contentStatus int
}

func (g *mvnGAR) requests() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hops
}

func (g *mvnGAR) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != mvnGARHost {
		return http.DefaultTransport.RoundTrip(req)
	}
	g.mu.Lock()
	g.hops++
	status := g.contentStatus
	g.mu.Unlock()

	user, pass, ok := req.BasicAuth()
	if !ok || user != "oauth2accesstoken" || !strings.HasPrefix(pass, "t52-tok-") {
		return grpReply(req, http.StatusUnauthorized, nil, ""), nil
	}
	switch {
	case strings.HasSuffix(req.URL.Path, "/maven-metadata.xml"):
		return grpReply(req, http.StatusOK, nil, mvnMetadataOf("1.0-gar")), nil
	case status != 0 && (strings.HasSuffix(req.URL.Path, ".jar") || strings.HasSuffix(req.URL.Path, ".pom")):
		return grpReply(req, status, nil, "refused"), nil
	}
	return grpReply(req, http.StatusOK, nil, "GAR"), nil
}

func mvnMetadataOf(version string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><metadata><groupId>com.acme</groupId><artifactId>lib</artifactId>` +
		`<versioning><latest>` + version + `</latest><release>` + version + `</release><versions><version>` + version +
		`</version></versions></versioning></metadata>`
}

// mvnCentral is a plain upstream that holds the artifact and version 2.0 in
// its metadata.
func mvnCentral(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/maven-metadata.xml") {
			_, _ = io.WriteString(w, mvnMetadataOf("2.0"))
			return
		}
		_, _ = io.WriteString(w, "CENTRAL")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// mvnGCPMember is the gcp proxy member pointed at the GAR.
func mvnGCPMember(name string) *domain.Repository {
	m := mavenProxyMember(name, mvnGARRemote)
	m.ProxyConfig["remote_auth"] = "gcp"
	return m
}

// lookupsOf reports every asset lookup of one repository.
type lookupsOf struct {
	repository.AssetRepo
	repo string
	seen chan struct{}
}

func (l lookupsOf) GetByPath(ctx context.Context, repo, path string) (*domain.Asset, error) {
	a, err := l.AssetRepo.GetByPath(ctx, repo, path)
	if repo == l.repo {
		l.seen <- struct{}{}
	}
	return a, err
}

// cloudMaven is a set of maven repositories — groups and their members — over
// the GAR transport, with the proxy.error webhooks recorded.
type cloudMaven struct {
	gar  *mvnGAR
	r    *gin.Engine
	hook *grpDispatcher
}

func newCloudMaven(t *testing.T, customize func(*formats.Deps), repos ...*domain.Repository) cloudMaven {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	gar := &mvnGAR{}
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{Transport: gar}
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })

	repoRepo := testutil.NewRepoRepo(repos...)
	hook := &grpDispatcher{}
	d := formats.Deps{
		Repos: repoRepo, Blobs: testutil.NewBlobStoreRepo(), Components: testutil.NewComponentRepo(),
		Assets: testutil.NewAssetRepo(), BlobStore: testutil.NewBlobStore(),
		BaseURL: "http://localhost:8080", RoutingRules: testutil.NewRoutingRuleRepo(), Webhooks: hook,
	}
	if customize != nil {
		customize(&d)
	}
	mavenH := maven.New(d)
	groupH := group.New(d, map[string]formats.FormatHandler{"maven2": mavenH})
	r := gin.New()
	r.Any("/repository/:repoName/*path", func(c *gin.Context) {
		repo, _ := repoRepo.Get(c.Request.Context(), c.Param("repoName"))
		if repo != nil && repo.Type == domain.TypeGroup {
			groupH.ServeHTTP(c)
			return
		}
		mavenH.ServeHTTP(c)
	})
	return cloudMaven{gar: gar, r: r, hook: hook}
}

// mavenGroupRepo is a maven group over the named members, in order.
func mavenGroupRepo(name string, members ...string) *domain.Repository {
	names := make([]any, 0, len(members))
	for _, m := range members {
		names = append(names, m)
	}
	return &domain.Repository{
		ID: "grp-" + name, Name: name, Format: "maven2", Type: domain.TypeGroup, Online: true,
		FormatConfig: map[string]any{"member_names": names},
	}
}

func (m cloudMaven) get(repo, path string) *httptest.ResponseRecorder {
	return doReq(m.r, http.MethodGet, "/repository/"+repo+path, "")
}

// assertNoCloudToken checks no body or webhook carries the cloud token or the
// token source's detail.
func assertNoCloudToken(t *testing.T, hook *grpDispatcher, bodies ...string) {
	t.Helper()
	for _, b := range bodies {
		assert.NotContains(t, b, "t52-tok-")
		assert.NotContains(t, b, "t52-detail-")
	}
	for _, e := range hook.proxyErrors() {
		assert.NotContains(t, fmt.Sprint(e.Asset), "t52-tok-")
		assert.NotContains(t, fmt.Sprint(e.Asset), "t52-detail-")
	}
}

// R20, I8: a gcp member that cannot authenticate and a Basic mirror that
// refuses are both skipped; when nothing serves, whichever failed first
// decides the answer.
func TestCloudAuth_MavenGroupBasicAndGCPFailures(t *testing.T) {
	refusing := refusingUpstream(t, http.StatusUnauthorized)
	central := mvnCentral(t)
	m := newCloudMaven(t, nil,
		mavenProxyMember("basic-401", refusing.URL), mvnGCPMember("gcp-roto"), mavenProxyMember("central", central.URL),
		mavenGroupRepo("t52-all", "basic-401", "gcp-roto", "central"),
		mavenGroupRepo("t52-basic-first", "basic-401", "gcp-roto"),
		mavenGroupRepo("t52-gcp-first", "gcp-roto", "basic-401"),
	)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})

	t.Run("a member serves", func(t *testing.T) {
		w := m.get("t52-all", mvnJar)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "CENTRAL", w.Body.String())
		assert.Equal(t, "central", w.Header().Get("X-Nexspence-Source"))
	})
	t.Run("the Basic mirror failed first", func(t *testing.T) {
		w := m.get("t52-basic-first", mvnJar)
		require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), `member \"basic-401\" could not answer: its upstream answered 401`)
		assert.NotContains(t, w.Body.String(), repoproxy.UpstreamAuthFailedMessage)
	})
	t.Run("the gcp member failed first", func(t *testing.T) {
		w := m.get("t52-gcp-first", mvnJar)
		require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		assert.JSONEq(t, `{"error":"upstream authentication failed"}`, w.Body.String())
		assert.NotContains(t, w.Body.String(), "gcp-roto")
		assert.NotContains(t, w.Body.String(), "basic-401")
	})
	assert.Zero(t, m.gar.requests(), "nothing reaches the GAR without a token")
	assertNoCloudToken(t, m.hook)
}

// CA34: the token is good and the GAR refuses the jar and the pom. Straight at
// the proxy the refusal is the answer, as with a Basic proxy in front of the
// same upstream; through a group it is #848's upstream failure — skipped, and
// reported generically when nothing else serves.
func TestCloudAuth_MavenGroupValidTokenUpstreamRefusal(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		for _, path := range []string{mvnJar, mvnPom} {
			t.Run(fmt.Sprintf("%d%s", status, path), func(t *testing.T) {
				refusing := refusingUpstream(t, status)
				central := mvnCentral(t)
				m := newCloudMaven(t, nil,
					mvnGCPMember("gcp"), mavenProxyMember("central", central.URL),
					mavenProxyMember("basic", refusing.URL),
					mavenGroupRepo("t52-gcp-central", "gcp", "central"),
					mavenGroupRepo("t52-gcp", "gcp"),
				)
				m.gar.contentStatus = status
				cloudauthtest.FakeTokens(t, cloudauthtest.Options{})

				direct := m.get("gcp", path)
				basic := m.get("basic", path)
				assert.Equal(t, status, direct.Code, direct.Body.String())
				assert.Equal(t, basic.Code, direct.Code, "the gcp proxy answers what a Basic proxy answers")

				served := m.get("t52-gcp-central", path)
				require.Equal(t, http.StatusOK, served.Code, served.Body.String())
				assert.Equal(t, "CENTRAL", served.Body.String())
				assert.Equal(t, "central", served.Header().Get("X-Nexspence-Source"))

				alone := m.get("t52-gcp", path)
				require.Equal(t, http.StatusBadGateway, alone.Code, alone.Body.String())
				assert.Contains(t, alone.Body.String(), fmt.Sprintf(`member \"gcp\" could not answer: its upstream answered %d`, status))

				assert.Positive(t, m.gar.requests())
				assertNoCloudToken(t, m.hook, direct.Body.String(), served.Body.String(), alone.Body.String())
			})
		}
	}
}

// H1: maven-metadata.xml is a merged index that is not strict — a member that
// failed contributes nothing. With no other member the group could not ask
// anyone, so it answers 502 and names that member (#863), never a 404 that
// would claim the index does not exist.
func TestCloudAuth_MavenGroupMetadataOmitsTheMember(t *testing.T) {
	central := mvnCentral(t)
	m := newCloudMaven(t, nil,
		mvnGCPMember("gcp-roto"), mavenProxyMember("central", central.URL),
		mavenGroupRepo("t52-gcp-central", "gcp-roto", "central"),
		mavenGroupRepo("t52-gcp", "gcp-roto"),
	)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})

	w := m.get("t52-gcp-central", mvnMetadata)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "<version>2.0</version>")
	assert.NotContains(t, w.Body.String(), "1.0-gar")
	assert.Equal(t, "central", w.Header().Get("X-Nexspence-Source"))

	w = m.get("t52-gcp", mvnMetadata)
	assert.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `member \"gcp-roto\" could not answer`)
	assert.NotContains(t, w.Body.String(), "t52-detail")
}

// R10, R20: two requests through the group for the same artifact share the
// gcp member's fill. Its owner and the request waiting on it both come out
// as a member that could not authenticate, so both are served by central.
func TestCloudAuth_MavenGroupSharedFillSkipsTheMember(t *testing.T) {
	central := mvnCentral(t)
	lookups := make(chan struct{}, 100)
	m := newCloudMaven(t, func(d *formats.Deps) {
		d.Assets = lookupsOf{AssetRepo: d.Assets, repo: "gcp-roto", seen: lookups}
	},
		mvnGCPMember("gcp-roto"), mavenProxyMember("central", central.URL),
		mavenGroupRepo("t52-gcp-central", "gcp-roto", "central"),
	)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Hanging: true})

	results := make(chan *httptest.ResponseRecorder, 2)
	go func() { results <- m.get("t52-gcp-central", mvnJar) }()
	// The owner looks the asset up twice, then blocks on the token.
	awaitGroupLookup(t, lookups)
	awaitGroupLookup(t, lookups)
	require.Eventually(t, func() bool { return tokens.Fetches() == 1 }, 5*time.Second, time.Millisecond)
	go func() { results <- m.get("t52-gcp-central", mvnJar) }()
	// The waiter's lookup is followed at once by joining the owner's fill.
	awaitGroupLookup(t, lookups)
	tokens.SetFailing(true)
	tokens.Release()

	for i := range 2 {
		select {
		case w := <-results:
			require.Equal(t, http.StatusOK, w.Code, "request %d: %s", i, w.Body.String())
			assert.Equal(t, "CENTRAL", w.Body.String())
			assert.Equal(t, "central", w.Header().Get("X-Nexspence-Source"))
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of 2 requests answered", i)
		}
	}
	assert.Equal(t, 1, tokens.Fetches(), "one fill for both requests")
	assert.Len(t, m.hook.proxyErrors(), 1, "the waiter took the owner's outcome")
	assert.Zero(t, m.gar.requests())
}

func awaitGroupLookup(t *testing.T, lookups <-chan struct{}) {
	t.Helper()
	select {
	case <-lookups:
	case <-time.After(5 * time.Second):
		t.Fatal("lookup did not run")
	}
}
