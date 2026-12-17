package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/api"
	"github.com/nexspence-oss/nexspence/internal/api/handlers"
	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// These tests install the gcs transport hook and a fake ADC source
// (process-wide): none of them runs in parallel, and nothing leaves the
// process.

const auditGCSMark = "T50-SECRET-MARK"

// auditEmptyBucket answers a gcs store's calls like an empty bucket.
type auditEmptyBucket struct{}

func (auditEmptyBucket) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	if req.Method == http.MethodGet && len(req.URL.Path) > 2 && req.URL.Path[len(req.URL.Path)-2:] == "/o" {
		_, _ = rec.WriteString(`{"kind":"storage#objects","items":[]}`)
	} else {
		rec.WriteHeader(http.StatusNotFound)
		_, _ = rec.WriteString(`{"error":{"code":404,"message":"No such object","errors":[{"reason":"notFound"}]}}`)
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// buildGCSAuditRouter mounts the real blob store handlers — the management
// routes and the /api/v1/blobstores maintenance ones — behind the audit
// middleware, with the GCP provider on for storage.googleapis.com.
func buildGCSAuditRouter(t *testing.T, auditRepo *testutil.AuditRepo, seed ...*domain.BlobStore) *gin.Engine {
	t.Helper()
	pol := cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", "storage.googleapis.com"}}
	cloudauthtest.Configure(t, pol)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	t.Cleanup(storage.SetGCSTransportForTest(auditEmptyBucket{}))

	assets := testutil.NewAssetRepo()
	blobs := testutil.NewBlobStoreRepo(seed...).WithAssets(assets)
	gc := &service.BlobGCService{Assets: assets, Stores: blobs, Resolver: testutil.NewFakeResolver(testutil.NewBlobStore())}
	h := handlers.NewBlobStoreHandler(blobs).WithGC(gc).WithCloudAuth(func() cloudauth.Policy { return pol })

	r := gin.New()
	r.Use(api.AuditMiddleware(nil, auditRepo))
	r.POST("/service/rest/v1/blobstores/:type", h.Create)
	r.PUT("/service/rest/v1/blobstores/:type/:name", h.Update)
	r.POST("/api/v1/blobstores/test", h.TestConnection)
	r.POST("/api/v1/blobstores/:name/compact", h.Compact)
	r.POST("/api/v1/blobstores/recompute-usage", h.RecomputeUsage)
	return r
}

func auditJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// assertGCSAuditContext checks the event context holds the gcs audit keys and
// nothing of the request beyond them: no credential, no URL parts.
func assertGCSAuditContext(t *testing.T, ctx map[string]any, want map[string]any) {
	t.Helper()
	assert.Equal(t, want, ctx)
	raw := auditJSON(t, ctx)
	for _, s := range []string{auditGCSMark, "PRIVATE KEY", "private_key", "credentials_json", "://", "u:p", "@"} {
		assert.NotContains(t, raw, s)
	}
}

// Spec 50, CA44 and R28: creating a gcs store records its name (the POST
// route has none), its mode and its endpoint's host — never the key.
func TestAuditMiddleware_BlobStoreGCS_Create_RecordsModeAndHost(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildGCSAuditRouter(t, repo)

	creds := `{"type":"service_account","private_key_id":"` + auditGCSMark + `","private_key":"x","client_email":"sa@p.iam.gserviceaccount.com"}`
	code := sendJSON(t, r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
		auditJSON(t, map[string]any{"name": "t50-json", "config": map[string]any{"bucket": "t50-blobs", "credentials_json": creds}}))
	require.Equal(t, http.StatusCreated, code)

	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "BLOBSTORE", e.Domain)
	assert.Equal(t, "CREATE", e.Action)
	assert.Equal(t, "success", e.Result)
	assert.Equal(t, "t50-json", e.EntityName)
	assertGCSAuditContext(t, e.Context, map[string]any{"blobstore": "t50-json", "mode": "json", "endpoint_host": "storage.googleapis.com"})
}

// Spec 50, CA44: a create the handler refuses (400) is recorded as denied
// with the same context; an edit records the store's resulting mode.
func TestAuditMiddleware_BlobStoreGCS_Rejected400_StillRecorded(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildGCSAuditRouter(t, repo, &domain.BlobStore{ID: "id-anon", Name: "t50-anon", Type: "gcs",
		Config: map[string]any{"bucket": "t50-blobs", "endpoint": "http://fake-gcs.t50.test:4443", "anonymous": true}})

	code := sendJSON(t, r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
		auditJSON(t, map[string]any{"name": "t50-adc", "config": map[string]any{"bucket": "t50-blobs", "endpoint": "https://attacker.example"}}))
	require.Equal(t, http.StatusBadRequest, code)
	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "denied", e.Result)
	assert.Equal(t, "t50-adc", e.EntityName)
	assertGCSAuditContext(t, e.Context, map[string]any{"blobstore": "t50-adc", "mode": "adc", "endpoint_host": "attacker.example"})

	repo2 := testutil.NewAuditRepo()
	r = rebindAudit(r, repo2)
	code = sendJSON(t, r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-anon",
		auditJSON(t, map[string]any{"config": map[string]any{"bucket": "t50-blobs", "endpoint": "http://u:p@fake-gcs.t50.test:4443", "anonymous": true}}))
	require.Equal(t, http.StatusBadRequest, code)
	e = awaitAudit(t, repo2, 1)[0]
	assert.Equal(t, "UPDATE", e.Action)
	assert.Equal(t, "denied", e.Result)
	assert.Equal(t, "t50-anon", e.EntityName)
	assertGCSAuditContext(t, e.Context, map[string]any{"blobstore": "t50-anon", "mode": "anonymous", "endpoint_host": "fake-gcs.t50.test:4443"})
}

// Spec 50, CA44 and PD4: a connection test is recorded — the action from the
// method, the operation in the context, the mode and host of what was
// tested, and no name (the test is not about a stored store) — whether the
// store answered or the handler refused the config.
func TestAuditMiddleware_BlobStoreGCS_TestConnection_Audited(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildGCSAuditRouter(t, repo)

	code := sendJSON(t, r, http.MethodPost, "/api/v1/blobstores/test",
		auditJSON(t, map[string]any{"type": "gcs", "config": map[string]any{"bucket": "t50-blobs"}}))
	require.Equal(t, http.StatusOK, code)
	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "BLOBSTORE", e.Domain)
	assert.Equal(t, "BLOBSTORE", e.EntityType)
	assert.Equal(t, "CREATE", e.Action)
	assert.Equal(t, "success", e.Result)
	assert.Empty(t, e.EntityName)
	assertGCSAuditContext(t, e.Context, map[string]any{"operation": "test", "mode": "adc", "endpoint_host": "storage.googleapis.com"})

	repo2 := testutil.NewAuditRepo()
	r = rebindAudit(r, repo2)
	code = sendJSON(t, r, http.MethodPost, "/api/v1/blobstores/test",
		auditJSON(t, map[string]any{"type": "gcs", "config": map[string]any{"bucket": "t50-blobs", "endpoint": "https://attacker.example"}}))
	require.Equal(t, http.StatusOK, code)
	e = awaitAudit(t, repo2, 1)[0]
	assertGCSAuditContext(t, e.Context, map[string]any{"operation": "test", "mode": "adc", "endpoint_host": "attacker.example"})
}

// Spec 50, CA44 and PD4: compact and recompute-usage leave an event with the
// operation; compact names its store, from the route. Other types too: the
// /api/v1/blobstores routes were not audited at all before.
func TestAuditMiddleware_BlobStoreGCS_CompactRecompute_Operation(t *testing.T) {
	for _, st := range []struct {
		path, op, name string
	}{
		{"/api/v1/blobstores/t50-gcs/compact?dry_run=true", "compact", "t50-gcs"},
		{"/api/v1/blobstores/recompute-usage", "recompute-usage", ""},
		{"/api/v1/blobstores/test", "test", ""},
	} {
		repo := testutil.NewAuditRepo()
		r := buildGCSAuditRouter(t, repo, &domain.BlobStore{ID: "id-gcs", Name: "t50-gcs", Type: "gcs",
			Config: map[string]any{"bucket": "t50-blobs", "endpoint": "http://fake-gcs.t50.test:4443", "anonymous": true}})
		body := ""
		if st.op == "test" {
			body = auditJSON(t, map[string]any{"type": "local", "config": map[string]any{"path": t.TempDir()}})
		}
		code := sendJSON(t, r, http.MethodPost, st.path, body)
		require.Less(t, code, 500, st.path)
		e := awaitAudit(t, repo, 1)[0]
		assert.Equal(t, "BLOBSTORE", e.Domain, st.path)
		assert.Equal(t, "CREATE", e.Action, st.path)
		assert.Equal(t, st.name, e.EntityName, st.path)
		assert.Equal(t, map[string]any{"operation": st.op}, e.Context, st.path)
	}
}

// Spec 50, CA44 and E12: a request the authorization layer refuses never
// reaches the handler, so its event (denied) has no mode or host, and a name
// only when the route carries one.
func TestAuditMiddleware_BlobStoreGCS_DeniedBeforeHandler_NoGCSData(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	forbid := func(c *gin.Context) { c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"}) }
	r.POST("/service/rest/v1/blobstores/:type", forbid)
	r.PUT("/service/rest/v1/blobstores/:type/:name", forbid)

	require.Equal(t, http.StatusForbidden, sendJSON(t, r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
		`{"name":"t50-gcs","config":{"bucket":"t50-blobs"}}`))
	e := awaitAudit(t, repo, 1)[0]
	assert.Equal(t, "denied", e.Result)
	assert.Empty(t, e.EntityName)
	assert.Empty(t, e.Context)

	repo2 := testutil.NewAuditRepo()
	r = rebindAudit(r, repo2)
	require.Equal(t, http.StatusForbidden, sendJSON(t, r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-gcs",
		`{"config":{"bucket":"t50-blobs"}}`))
	e = awaitAudit(t, repo2, 1)[0]
	assert.Equal(t, "t50-gcs", e.EntityName)
	assert.Empty(t, e.Context)
}

// Spec 50, CA44 and R28: an endpoint with userinfo, a path or a query
// records its host only, and a credential never reaches the event — not even
// a malformed one, nor one passed where it does not belong.
func TestAuditMiddleware_BlobStoreGCS_NoUserinfoNoCredential(t *testing.T) {
	repo := testutil.NewAuditRepo()
	r := buildGCSAuditRouter(t, repo)
	userinfo := "deploy" + ":" + "hunter2"
	code := sendJSON(t, r, http.MethodPost, "/service/rest/v1/blobstores/gcs", auditJSON(t, map[string]any{
		"name": "t50-x", "config": map[string]any{
			"bucket": "t50-blobs", "endpoint": "https://" + userinfo + "@storage.googleapis.com/p?x=1",
			"credentials_json": auditGCSMark + " not json", "private_key": auditGCSMark}}))
	require.Equal(t, http.StatusBadRequest, code)
	e := awaitAudit(t, repo, 1)[0]
	assertGCSAuditContext(t, e.Context, map[string]any{"blobstore": "t50-x", "mode": "json", "endpoint_host": "storage.googleapis.com"})
	assert.NotContains(t, auditJSON(t, e.Context), "hunter2")
}
