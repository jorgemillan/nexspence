package api_test

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/nexspence-oss/nexspence/internal/api"
	"github.com/nexspence-oss/nexspence/internal/api/handlers"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// buildBlobStoreAuditRouter mounts the real blob store maintenance handlers
// behind the audit middleware, the way the router does.
func buildBlobStoreAuditRouter(auditRepo *testutil.AuditRepo) *gin.Engine {
	h := handlers.NewBlobStoreHandler(testutil.NewBlobStoreRepo())
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, auditRepo))
	r.POST("/service/rest/v1/blobstores/:type", h.Create)
	r.PUT("/service/rest/v1/blobstores/:type/:name", h.Update)
	r.DELETE("/service/rest/v1/blobstores/:name", h.Delete)
	return r
}

// The events an s3 store's create, edit and delete leave behind keep the
// shape they have always had: blob store domain and entity, the action from
// the method, the name only when the route carries it, and nothing from the
// request body — the secret key least of all.
func TestAuditMiddleware_BlobStoreS3_EventShapeUnchanged(t *testing.T) {
	steps := []struct {
		method, path, body string
		wantCode           int
		wantAction         string
		wantName           string
		wantResult         string
	}{
		{http.MethodPost, "/service/rest/v1/blobstores/s3",
			`{"name":"aud-s3","config":{"bucket":"b","region":"us-east-1","secret_key":"aud-secret-value"}}`,
			http.StatusCreated, "CREATE", "", "success"},
		{http.MethodPut, "/service/rest/v1/blobstores/s3/aud-s3",
			`{"config":{"bucket":"b2","region":"us-east-1","secret_key":"aud-secret-value-2"}}`,
			http.StatusOK, "UPDATE", "aud-s3", "success"},
		{http.MethodPost, "/service/rest/v1/blobstores/s3", `{not json`,
			http.StatusBadRequest, "CREATE", "", "denied"},
		{http.MethodDelete, "/service/rest/v1/blobstores/aud-s3", ``,
			http.StatusNoContent, "DELETE", "aud-s3", "success"},
	}
	for i, st := range steps {
		repo := testutil.NewAuditRepo()
		r := buildBlobStoreAuditRouter(repo)
		if i > 0 {
			// Every step but the first acts on a store that already exists.
			_ = sendJSON(t, r, steps[0].method, steps[0].path, steps[0].body)
			awaitAudit(t, repo, 1)
			repo = testutil.NewAuditRepo()
			r = rebindAudit(r, repo)
		}
		code := sendJSON(t, r, st.method, st.path, st.body)
		assert.Equal(t, st.wantCode, code, st.path)
		e := awaitAudit(t, repo, 1)[0]
		assert.Equal(t, "BLOBSTORE", e.Domain)
		assert.Equal(t, "BLOBSTORE", e.EntityType)
		assert.Equal(t, st.wantAction, e.Action)
		assert.Equal(t, st.wantName, e.EntityName)
		assert.Equal(t, st.wantResult, e.Result)
		assert.Empty(t, e.Context, "no request data is recorded for blob store events")
		assert.Equal(t, "anonymous", e.Username)
	}
}

// rebindAudit returns a router over the same handlers whose audit events go
// to repo, so a step's own event is the only one it sees.
func rebindAudit(prev *gin.Engine, repo *testutil.AuditRepo) *gin.Engine {
	r := gin.New()
	r.Use(api.AuditMiddleware(nil, repo))
	for _, rt := range prev.Routes() {
		r.Handle(rt.Method, rt.Path, rt.HandlerFunc)
	}
	return r
}
