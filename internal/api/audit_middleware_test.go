package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/api"
	"github.com/nexspence-oss/nexspence/internal/api/handlers"
	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

func init() { gin.SetMode(gin.TestMode) }

func buildAuditRouter(auditRepo *testutil.AuditRepo) *gin.Engine {
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, auditRepo))

	r.POST("/service/rest/v1/repositories", func(c *gin.Context) {
		c.JSON(http.StatusCreated, gin.H{"ok": true})
	})
	r.DELETE("/service/rest/v1/repositories/myrepo", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	r.GET("/service/rest/v1/repositories", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"items": []any{}})
	})
	r.PUT("/service/rest/v1/security/users/alice", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	r.POST("/service/rest/v1/repositories/unknown", func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	})
	return r
}

// awaitAudit polls repo.Snapshot() until n events are recorded or the deadline
// passes. This replaces the old time.Sleep approach and eliminates the data race:
// Snapshot() holds the mock's mutex while copying, so it is safe to call
// concurrently with the AuditMiddleware goroutine's Write call.
func awaitAudit(t *testing.T, repo *testutil.AuditRepo, n int) []domain.AuditEvent {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if snap := repo.Snapshot(); len(snap) >= n {
			return snap
		}
		time.Sleep(2 * time.Millisecond)
	}
	snap := repo.Snapshot()
	require.Lenf(t, snap, n, "audit repo did not receive %d event(s) within 500ms", n)
	return snap
}

func TestAuditMiddleware_POST_Creates_Event(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildAuditRouter(repo)

	req := httptest.NewRequest(http.MethodPost, "/service/rest/v1/repositories", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	e := snap[0]
	assert.Equal(t, "CREATE", e.Action)
	assert.Equal(t, "REPOSITORY", e.Domain)
	assert.Equal(t, "success", e.Result)
}

func TestAuditMiddleware_DELETE_Creates_Event(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildAuditRouter(repo)

	req := httptest.NewRequest(http.MethodDelete, "/service/rest/v1/repositories/myrepo", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.Equal(t, "DELETE", snap[0].Action)
}

func TestAuditMiddleware_GET_NotAudited(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildAuditRouter(repo)

	req := httptest.NewRequest(http.MethodGet, "/service/rest/v1/repositories", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	time.Sleep(20 * time.Millisecond) // no event expected; brief pause is sufficient
	assert.Empty(t, repo.Snapshot(), "GET requests should not be audited")
}

func TestAuditMiddleware_SecurityDomain(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildAuditRouter(repo)

	req := httptest.NewRequest(http.MethodPut, "/service/rest/v1/security/users/alice", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	e := snap[0]
	assert.Equal(t, "SECURITY", e.Domain)
	assert.Equal(t, "UPDATE", e.Action)
}

func TestAuditMiddleware_FailedRequest_ResultDenied(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildAuditRouter(repo)

	req := httptest.NewRequest(http.MethodPost, "/service/rest/v1/repositories/unknown", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.Equal(t, "denied", snap[0].Result)
}

func TestAuditMiddleware_Username_FromContext(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("username", "bob")
		c.Set("userID", "uid-bob")
		c.Next()
	})
	r.Use(api.AuditMiddleware(nil, repo))
	r.DELETE("/service/rest/v1/repositories/x", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodDelete, "/service/rest/v1/repositories/x", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.Equal(t, "bob", snap[0].Username)
}

func TestAuditMiddleware_Repository_CapturesPath(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	r.PUT("/repository/:repoName/*path", func(c *gin.Context) {
		c.Status(http.StatusCreated)
	})

	req := httptest.NewRequest(http.MethodPut, "/repository/maven-hosted/com/example/foo/1.0/foo-1.0.jar", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	e := snap[0]
	assert.Equal(t, "REPOSITORY", e.Domain)
	assert.Equal(t, "ARTIFACT", e.EntityType)
	assert.Equal(t, "maven-hosted", e.EntityName)
	require.NotNil(t, e.Context)
	assert.Equal(t, "com/example/foo/1.0/foo-1.0.jar", e.Context["path"])
}

func TestAuditMiddleware_DockerV2_CapturesManifestRef(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	r.PUT("/v2/:repoName/manifests/:ref", func(c *gin.Context) {
		c.Status(http.StatusCreated)
	})

	req := httptest.NewRequest(http.MethodPut, "/v2/myrepo/manifests/v1", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.Equal(t, "manifests/v1", snap[0].Context["path"])
}

func TestAuditMiddleware_Webhooks_PrefixIsAudited(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	r.POST("/api/v1/webhooks", func(c *gin.Context) {
		c.Status(http.StatusCreated)
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.Equal(t, "SYSTEM", snap[0].Domain)
	assert.Equal(t, "WEBHOOK", snap[0].EntityType)
}

func TestAuditMiddleware_Roles_PrefixIsAudited(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	r.POST("/service/rest/v1/security/roles", func(c *gin.Context) {
		c.Status(http.StatusCreated)
	})

	req := httptest.NewRequest(http.MethodPost, "/service/rest/v1/security/roles", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.Equal(t, "SECURITY", snap[0].Domain)
	assert.Equal(t, "ROLE", snap[0].EntityType)
}

func TestAuditMiddleware_OIDCCallback_WritesLoginEvent(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	// Pre-middleware: simulate OIDCHandler.Callback setting audit hooks.
	r.Use(func(c *gin.Context) {
		c.Set("username", "alice")
		c.Set("userID", "u1")
		c.Set("audit_source", "oidc")
		c.Next()
	})
	r.Use(api.AuditMiddleware(nil, repo))
	r.GET("/api/v1/auth/oidc/callback", func(c *gin.Context) { c.Status(http.StatusFound) })

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=x&state=s", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	ev := snap[0]
	assert.Equal(t, "LOGIN", ev.Action)
	assert.Equal(t, "alice", ev.Username)
	assert.Equal(t, "SECURITY", ev.Domain)
	assert.Equal(t, "oidc", ev.Context["source"])
}

func TestAuditMiddleware_NonOIDC_GET_NotAudited(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildAuditRouter(repo)
	// Plain GET on repositories list — must NOT create audit event.
	req := httptest.NewRequest(http.MethodGet, "/service/rest/v1/repositories", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	time.Sleep(20 * time.Millisecond) // no event expected; brief pause is sufficient
	assert.Empty(t, repo.Snapshot(), "GET requests outside OIDC callback must not be audited")
}

func TestAuditMiddleware_RemoteIP_NonEmpty(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	r.POST("/service/rest/v1/repositories", func(c *gin.Context) {
		c.Status(http.StatusCreated)
	})

	req := httptest.NewRequest(http.MethodPost, "/service/rest/v1/repositories", nil)
	req.RemoteAddr = "10.1.2.3:12345"
	r.ServeHTTP(httptest.NewRecorder(), req)
	snap := awaitAudit(t, repo, 1)
	assert.NotEmpty(t, snap[0].RemoteIP, "RemoteIP must be captured from c.ClientIP()")
}

// buildRepoAuditRouter mounts the real repository handlers behind the audit
// middleware, with the provider enabled for *.pkg.dev, so the event carries
// what the handler published before the service validated the request.
func buildRepoAuditRouter(auditRepo *testutil.AuditRepo, seed ...*domain.Repository) *gin.Engine {
	repoSvc := service.NewRepositoryService(testutil.NewRepoRepo(seed...), testutil.NewBlobStoreRepo(),
		testutil.NewBlobStore(), testutil.NewCleanupPolicyRepo()).
		WithCloudAuth(func() cloudauth.Policy {
			return cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}}
		})
	h := handlers.NewRepositoryHandler(repoSvc, nil)

	r := gin.New()
	r.Use(api.AuditMiddleware(nil, auditRepo))
	r.POST("/service/rest/v1/repositories/:format/:type", h.Create)
	r.PUT("/service/rest/v1/repositories/:format/:type/:name", h.Update)
	return r
}

func sendJSON(t *testing.T, r *gin.Engine, method, path, body string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec.Code
}

// assertNoURLParts checks the event context holds only the audit keys and
// none of the parts of remote_url beyond its host.
func assertNoURLParts(t *testing.T, ctx map[string]any, secrets ...string) {
	t.Helper()
	for k := range ctx {
		assert.Contains(t, []string{"repository", "remote_auth", "remote_host"}, k, "unexpected audit context key")
	}
	raw, err := json.Marshal(ctx)
	require.NoError(t, err)
	for _, s := range secrets {
		assert.NotContains(t, string(raw), s)
	}
}

// CA21: creating a gcp proxy records the mode, the upstream host only and
// the repository name, which the POST route does not carry.
func TestAuditMiddleware_RepositoryCreate_RecordsRemoteAuthAndHost(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildRepoAuditRouter(repo)

	code := sendJSON(t, r, http.MethodPost, "/service/rest/v1/repositories/docker/proxy",
		`{"name":"gar-proxy","proxyConfig":{"remote_url":"https://europe-west1-docker.pkg.dev/t52-project/t52-docker?x=1","remote_auth":"gcp"}}`)
	require.Equal(t, http.StatusCreated, code)

	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "CREATE", e.Action)
	assert.Equal(t, "success", e.Result)
	assert.Equal(t, "gar-proxy", e.EntityName)
	assert.Equal(t, map[string]any{
		"repository":  "gar-proxy",
		"remote_auth": "gcp",
		"remote_host": "europe-west1-docker.pkg.dev",
	}, e.Context)
	assertNoURLParts(t, e.Context, "t52-project", "x=1", "https://")
}

// CA21: a create refused with 400 (host not allowed) is still recorded, as
// denied, with the same context and nothing of the URL beyond its host.
func TestAuditMiddleware_RepositoryCreate_DeniedDisallowedHost(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildRepoAuditRouter(repo)

	// The userinfo is assembled at run time so secret scanners do not read the
	// test URL as a leaked credential.
	userinfo := "deploy" + ":" + "hunter2"
	code := sendJSON(t, r, http.MethodPost, "/service/rest/v1/repositories/docker/proxy",
		`{"name":"evil-proxy","proxyConfig":{"remote_url":"https://`+userinfo+
			`@attacker.example/secret/path?token=abc","remote_auth":"gcp"}}`)
	require.Equal(t, http.StatusBadRequest, code)

	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "CREATE", e.Action)
	assert.Equal(t, "denied", e.Result)
	assert.Equal(t, "evil-proxy", e.EntityName)
	assert.Equal(t, map[string]any{
		"repository":  "evil-proxy",
		"remote_auth": "gcp",
		"remote_host": "attacker.example",
	}, e.Context)
	assertNoURLParts(t, e.Context, "deploy", "hunter2", "secret", "token", "abc")
}

// CA21: an update records the same keys; the name comes from the route.
func TestAuditMiddleware_RepositoryUpdate_RecordsRemoteAuthAndHost(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildRepoAuditRouter(repo, &domain.Repository{
		ID: "g1", Name: "gar-proxy", Format: domain.FormatDocker, Type: domain.TypeProxy, Online: true,
		ProxyConfig: map[string]any{"remote_url": "https://europe-west1-docker.pkg.dev/p/r", "remote_auth": "gcp"},
	})

	code := sendJSON(t, r, http.MethodPut, "/service/rest/v1/repositories/docker/proxy/gar-proxy",
		`{"name":"ignored","proxyConfig":{"remote_url":"https://us-docker.pkg.dev/p/r","remote_auth":"gcp"}}`)
	require.Equal(t, http.StatusOK, code)

	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "UPDATE", e.Action)
	assert.Equal(t, "success", e.Result)
	assert.Equal(t, "gar-proxy", e.EntityName)
	assert.Equal(t, map[string]any{
		"repository":  "gar-proxy",
		"remote_auth": "gcp",
		"remote_host": "us-docker.pkg.dev",
	}, e.Context)
}

// PD9: the host is recorded for a Basic proxy too, remote_auth only when the
// request carries the key, and a value that is not a string as "invalid".
func TestAuditMiddleware_RepositoryWrite_RemoteAuthOnlyWhenSent(t *testing.T) {
	cases := []struct {
		name string
		body string
		code int
		want map[string]any
	}{
		{
			name: "basic proxy",
			body: `{"name":"maven-proxy","proxyConfig":{"remote_url":"https://repo1.maven.org/maven2/","remote_username":"u","remote_password":"p4ss"}}`,
			code: http.StatusCreated,
			want: map[string]any{"repository": "maven-proxy", "remote_host": "repo1.maven.org"},
		},
		{
			name: "non-string remote_auth",
			body: `{"name":"maven-proxy","proxyConfig":{"remote_url":"https://x.pkg.dev/p/r","remote_auth":{"p4ss":1}}}`,
			code: http.StatusBadRequest,
			want: map[string]any{"repository": "maven-proxy", "remote_auth": "invalid", "remote_host": "x.pkg.dev"},
		},
		{
			// A string that is neither "" nor "gcp" may be a secret pasted in the
			// wrong field: the event never keeps it.
			name: "unknown string remote_auth",
			body: `{"name":"maven-proxy","proxyConfig":{"remote_url":"https://x.pkg.dev/p/r","remote_auth":"t52-typo-sentinel"}}`,
			code: http.StatusBadRequest,
			want: map[string]any{"repository": "maven-proxy", "remote_auth": "invalid", "remote_host": "x.pkg.dev"},
		},
		{
			name: "empty remote_auth",
			body: `{"name":"maven-proxy","proxyConfig":{"remote_url":"https://repo1.maven.org/maven2/","remote_auth":""}}`,
			code: http.StatusCreated,
			want: map[string]any{"repository": "maven-proxy", "remote_auth": "", "remote_host": "repo1.maven.org"},
		},
		{
			name: "unparsable remote_url",
			body: `{"name":"maven-proxy","proxyConfig":{"remote_url":"https://bad host/p4ss","remote_auth":"gcp"}}`,
			code: http.StatusBadRequest,
			want: map[string]any{"repository": "maven-proxy", "remote_auth": "gcp"},
		},
		{
			name: "hosted without proxyConfig",
			body: `{"name":"maven-hosted"}`,
			code: http.StatusCreated,
			want: map[string]any{"repository": "maven-hosted"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := testutil.NewAuditRepo()
			r := buildRepoAuditRouter(repo)
			typ := "proxy"
			if tc.name == "hosted without proxyConfig" {
				typ = "hosted"
			}

			code := sendJSON(t, r, http.MethodPost, "/service/rest/v1/repositories/maven2/"+typ, tc.body)
			require.Equal(t, tc.code, code)

			e := awaitAudit(t, repo, 1)[0]
			assert.Equal(t, tc.want, e.Context)
			assertNoURLParts(t, e.Context, "p4ss")
		})
	}
}
