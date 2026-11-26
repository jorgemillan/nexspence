package handlers_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/nexspence-oss/nexspence/internal/api/handlers"
	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

const gcpRemoteURL = "https://europe-west1-docker.pkg.dev/t52-project/t52-docker"

// mountReposCloudAuth is mountRepos with the outbound cloud-auth policy the
// service validates remote_auth against.
func mountReposCloudAuth(t *testing.T, policy cloudauth.Policy) (*gin.Engine, *testutil.RepoRepo) {
	t.Helper()
	repos := testutil.NewRepoRepo()
	repoSvc := service.NewRepositoryService(repos, testutil.NewBlobStoreRepo(), testutil.NewBlobStore(), testutil.NewCleanupPolicyRepo()).
		WithCloudAuth(func() cloudauth.Policy { return policy })
	rbacSvc := service.NewRBACService(emptyRBACRepo{}, repos, zap.NewNop().Sugar(), true)
	h := handlers.NewRepositoryHandler(repoSvc, rbacSvc)

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("userID", "admin")
		c.Set("roles", []string{"nx-admin"})
		c.Next()
	})
	r.GET("/service/rest/v1/repositories", h.List)
	r.GET("/service/rest/v1/repositories/:name", h.Get)
	r.POST("/service/rest/v1/repositories/:format/:type", h.Create)
	r.PUT("/service/rest/v1/repositories/:format/:type/:name", h.Update)
	r.PATCH("/service/rest/v1/repositories/:name", h.Patch)
	return r, repos
}

func gcpProxyBody() map[string]any {
	return map[string]any{
		"name":   "gar-proxy",
		"online": true,
		"proxyConfig": map[string]any{
			"remote_url":  gcpRemoteURL,
			"remote_auth": "gcp",
		},
	}
}

// assertGCPProxyConfig checks a response's proxyConfig carries the mode as
// stored and nothing else: no token, no new "*_set" marker.
func assertGCPProxyConfig(t *testing.T, raw json.RawMessage) {
	t.Helper()
	var pc map[string]any
	require.NoError(t, json.Unmarshal(raw, &pc))
	assert.Equal(t, map[string]any{"remote_url": gcpRemoteURL, "remote_auth": "gcp"}, pc)
}

func proxyConfigOf(t *testing.T, body []byte) json.RawMessage {
	t.Helper()
	var resp struct {
		ProxyConfig json.RawMessage `json:"proxyConfig"`
	}
	require.NoError(t, json.Unmarshal(body, &resp))
	return resp.ProxyConfig
}

// CA18: remote_auth is a mode, not a secret: every read and write of a gcp
// proxy shows it as stored.
func TestRepositoryHandler_RemoteAuthGCP_RoundTrip(t *testing.T) {
	r, repos := mountReposCloudAuth(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})

	rec := do(t, r, http.MethodPost, "/service/rest/v1/repositories/docker/proxy", gcpProxyBody())
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assertGCPProxyConfig(t, proxyConfigOf(t, rec.Body.Bytes()))

	rec = do(t, r, http.MethodGet, "/service/rest/v1/repositories/gar-proxy", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assertGCPProxyConfig(t, proxyConfigOf(t, rec.Body.Bytes()))

	rec = do(t, r, http.MethodGet, "/service/rest/v1/repositories", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var list []struct {
		ProxyConfig json.RawMessage `json:"proxyConfig"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list, 1)
	assertGCPProxyConfig(t, list[0].ProxyConfig)

	body := gcpProxyBody()
	body["description"] = "edited"
	rec = do(t, r, http.MethodPut, "/service/rest/v1/repositories/docker/proxy/gar-proxy", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assertGCPProxyConfig(t, proxyConfigOf(t, rec.Body.Bytes()))

	rec = do(t, r, http.MethodPatch, "/service/rest/v1/repositories/gar-proxy", map[string]any{"online": false})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assertGCPProxyConfig(t, proxyConfigOf(t, rec.Body.Bytes()))

	stored, err := repos.Get(testContext(), "gar-proxy")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"remote_url": gcpRemoteURL, "remote_auth": "gcp"}, stored.ProxyConfig,
		"nothing secret is stored for a gcp proxy")
}

// CA5: the refusal reaches the client as a 400 {error} naming the setting,
// and nothing is created.
func TestRepositoryHandler_RemoteAuthGCP_ProviderDisabled_400(t *testing.T) {
	r, repos := mountReposCloudAuth(t, cloudauth.Policy{})

	rec := do(t, r, http.MethodPost, "/service/rest/v1/repositories/docker/proxy", gcpProxyBody())

	require.Equal(t, http.StatusBadRequest, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t,
		`invalid input: proxyConfig.remote_auth "gcp" requires outbound.cloud_auth.gcp.enabled=true in the server configuration`,
		resp["error"])
	_, err := repos.Get(testContext(), "gar-proxy")
	assert.Error(t, err)
}

// CA7: a PUT moving remote_url off the allowed hosts answers 400 and the
// repository reads back exactly as before.
func TestRepositoryHandler_RemoteAuthGCP_PutDisallowedHost_400(t *testing.T) {
	r, _ := mountReposCloudAuth(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	require.Equal(t, http.StatusCreated,
		do(t, r, http.MethodPost, "/service/rest/v1/repositories/docker/proxy", gcpProxyBody()).Code)
	before := do(t, r, http.MethodGet, "/service/rest/v1/repositories/gar-proxy", nil).Body.String()

	body := gcpProxyBody()
	body["proxyConfig"].(map[string]any)["remote_url"] = "https://attacker.example"
	rec := do(t, r, http.MethodPut, "/service/rest/v1/repositories/docker/proxy/gar-proxy", body)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(),
		`proxyConfig.remote_url is not allowed for remote_auth \"gcp\": host is not in outbound.cloud_auth.gcp.allowed_hosts`)
	assert.Equal(t, before, do(t, r, http.MethodGet, "/service/rest/v1/repositories/gar-proxy", nil).Body.String())
}

// CA9: a non-string remote_auth arriving as JSON is a 400, never a 500.
func TestRepositoryHandler_RemoteAuth_NonStringValues_400(t *testing.T) {
	r, _ := mountReposCloudAuth(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	for _, v := range []any{nil, false, 1, map[string]any{}, "GCP"} {
		body := gcpProxyBody()
		body["proxyConfig"].(map[string]any)["remote_auth"] = v

		rec := do(t, r, http.MethodPost, "/service/rest/v1/repositories/docker/proxy", body)

		assert.Equal(t, http.StatusBadRequest, rec.Code, "remote_auth %v", v)
		assert.Contains(t, rec.Body.String(), `proxyConfig.remote_auth must be \"gcp\" or absent`)
	}
}
