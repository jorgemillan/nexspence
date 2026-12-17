package handlers_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/api/handlers"
	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// These tests install a process-wide cloudauth policy, a fake ADC token
// source and the gcs transport hook: none of them runs in parallel. Nothing
// leaves the process: every gcs request ends in fakeGCS.

const (
	gcsMark    = "T50-SECRET-MARK"
	gcsSAEmail = "t50-sa@t50-project.iam.gserviceaccount.com"
	gcsEmu     = "http://fake-gcs.t50.test:4443"
)

var (
	gcsPolicyGoogle = cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", "storage.googleapis.com"}}
	gcsPolicyOff    = cloudauth.Policy{AllowedHosts: []string{"*.pkg.dev", "storage.googleapis.com"}}
	gcsPolicyDflt   = cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}}
)

var (
	handlerKeyOnce sync.Once
	handlerKeyPEM  string
)

// gcsKey is a service account key made for this test binary, with the
// marker in private_key_id. extra members are appended verbatim.
func gcsKey(t *testing.T, extra ...string) string {
	t.Helper()
	handlerKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		handlerKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	pk, _ := json.Marshal(handlerKeyPEM)
	members := append([]string{`"type":"service_account"`, `"private_key_id":"` + gcsMark + `-kid"`,
		`"private_key":` + string(pk), `"client_email":"` + gcsSAEmail + `"`}, extra...)
	return "{" + strings.Join(members, ",") + "}"
}

type gcsHit struct{ host, method, path, auth string }

// fakeGCS answers, under the gate, like Google's token endpoint and like a
// GCS bucket that exists and is empty — or, per mode, like a bucket that
// does not exist ("missing"), a refused permission ("denied") or a token
// endpoint that rejects the key ("badkey").
type fakeGCS struct {
	mu   sync.Mutex
	hits []gcsHit
	mode atomic.Value
}

func installFakeGCS(t *testing.T) *fakeGCS {
	t.Helper()
	f := &fakeGCS{}
	f.mode.Store("")
	t.Cleanup(storage.SetGCSTransportForTest(f))
	return f
}

func (f *fakeGCS) setMode(m string) { f.mode.Store(m) }

func (f *fakeGCS) recorded() []gcsHit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]gcsHit(nil), f.hits...)
}

func (f *fakeGCS) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.hits = append(f.hits, gcsHit{host: req.URL.Host, method: req.Method, path: req.URL.Path, auth: req.Header.Get("Authorization")})
	f.mu.Unlock()
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	mode, _ := f.mode.Load().(string)
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	apiErr := func(code int, reason, msg string) {
		rec.WriteHeader(code)
		_, _ = fmt.Fprintf(rec, `{"error":{"code":%d,"message":%q,"errors":[{"message":%q,"reason":%q}]}}`, code, msg, msg, reason)
	}
	switch {
	case req.URL.Host == "oauth2.googleapis.com":
		if mode == "badkey" {
			rec.WriteHeader(http.StatusBadRequest)
			_, _ = rec.WriteString(`{"error":"invalid_grant","error_description":"t52-detail-1 ` + gcsMark + `"}`)
			break
		}
		_, _ = rec.WriteString(`{"access_token":"t50-key-tok-1","token_type":"Bearer","expires_in":3600}`)
	case mode == "missing":
		apiErr(http.StatusNotFound, "notFound", "The specified bucket does not exist.")
	case mode == "denied":
		apiErr(http.StatusForbidden, "forbidden", gcsSAEmail+" does not have storage.objects.list access to the Google Cloud Storage bucket. "+gcsMark)
	case strings.HasSuffix(req.URL.Path, "/o") && req.Method == http.MethodGet:
		_, _ = rec.WriteString(`{"kind":"storage#objects","items":[]}`)
	default:
		apiErr(http.StatusNotFound, "notFound", "No such object")
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// countingServer counts the requests it gets: a refused config never
// contacts what it names.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

type gcsMount struct {
	r      *gin.Engine
	blobs  *testutil.BlobStoreRepo
	reg    *storage.Registry
	fake   *fakeGCS
	tokens *cloudauthtest.Tokens
}

// mountGCSBlobStores is mountBlobStores with the outbound cloud-auth policy
// (process-wide, for the store constructor, and through WithCloudAuth, for
// the handler), a registry, a fake ADC source and the fake GCS.
func mountGCSBlobStores(t *testing.T, policy cloudauth.Policy, stores ...*domain.BlobStore) *gcsMount {
	t.Helper()
	cloudauthtest.Configure(t, policy)
	m := &gcsMount{
		tokens: cloudauthtest.FakeTokens(t, cloudauthtest.Options{}),
		fake:   installFakeGCS(t),
		reg:    storage.NewRegistry(testutil.NewBlobStore()),
	}
	repoRepo := testutil.NewRepoRepo()
	assetRepo := testutil.NewAssetRepo()
	m.blobs = testutil.NewBlobStoreRepo(stores...).WithAssets(assetRepo)
	gc := &service.BlobGCService{Assets: assetRepo, Stores: m.blobs, Resolver: testutil.NewFakeResolver(testutil.NewBlobStore())}
	h := handlers.NewBlobStoreHandler(m.blobs).
		WithUsageDeps(repoRepo, assetRepo).
		WithRegistry(m.reg).
		WithGC(gc).
		WithCloudAuth(func() cloudauth.Policy { return policy })

	m.r = gin.New()
	m.r.Use(func(c *gin.Context) { c.Set("roles", []string{"nx-admin"}); c.Next() })
	m.r.GET("/service/rest/v1/blobstores", h.List)
	m.r.GET("/service/rest/v1/blobstores/:name", h.Get)
	m.r.POST("/service/rest/v1/blobstores/:type", h.Create)
	m.r.PUT("/service/rest/v1/blobstores/:type/:name", h.Update)
	m.r.DELETE("/service/rest/v1/blobstores/:name", h.Delete)
	m.r.GET("/api/v1/blob-stores/:name/usage", h.Usage)
	m.r.POST("/api/v1/blobstores/test", h.TestConnection)
	m.r.POST("/api/v1/blobstores/recompute-usage", h.RecomputeUsage)
	return m
}

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return body.Error
}

// testResult decodes a TestConnection answer, always a 200.
func testResult(t *testing.T, rec *httptest.ResponseRecorder) (bool, string) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	return body.OK, body.Error
}

func assertNoGCSSecret(t *testing.T, body string) {
	t.Helper()
	for _, s := range []string{gcsMark, "PRIVATE KEY", "BEGIN", "t50-key-tok", "t52-tok-", "t52-detail-", "blob_stores_type_check", "CHECK"} {
		assert.NotContains(t, body, s)
	}
}

func gcsStore(name string, cfg map[string]any) *domain.BlobStore {
	return &domain.BlobStore{ID: "id-" + name, Name: name, Type: "gcs", Config: cfg}
}

// Spec 50, CA1 and R4: an anonymous emulator store and a key store are
// created with 201; the answer is the redacted config.
func TestBlobStore_GCS_Create_201Redacted(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle)

	rec := do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs", map[string]any{
		"name": "t50-gcs", "config": map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var got domain.BlobStore
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, "gcs", got.Type)
	assert.Equal(t, map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true}, got.Config)

	rec = do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs", map[string]any{
		"name": "t50-json", "config": map[string]any{"bucket": "t50-blobs", "credentials_json": gcsKey(t), "credentials_json_set": true}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assertNoGCSSecret(t, rec.Body.String())
	var gotJSON domain.BlobStore
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &gotJSON))
	assert.Equal(t, map[string]any{"bucket": "t50-blobs", "credentials_json_set": true}, gotJSON.Config)
	stored, _ := m.blobs.Get(context.Background(), "t50-json")
	assert.Equal(t, gcsKey(t), stored.Config["credentials_json"], "the key is stored as sent")
	assert.Empty(t, m.fake.recorded(), "creating a store contacts nothing")
}

// Spec 50, CA3, CA5 and R2: every invalid config is a 400 that names the key,
// never a 500 or the CHECK, and never repeats the credential.
func TestBlobStore_GCS_Create_InvalidConfig_400(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle)
	big := `{"type":"service_account","private_key":"` + strings.Repeat(gcsMark, 64*1024/len(gcsMark)+1) + `"}`
	cases := map[string]struct {
		config map[string]any
		key    string
	}{
		"no bucket":             {map[string]any{"endpoint": gcsEmu, "anonymous": true}, "bucket"},
		"empty bucket":          {map[string]any{"bucket": ""}, "bucket"},
		"short bucket":          {map[string]any{"bucket": "ab"}, "bucket"},
		"long bucket":           {map[string]any{"bucket": strings.Repeat("a", 64)}, "bucket"},
		"uppercase bucket":      {map[string]any{"bucket": "Bucket"}, "bucket"},
		"leading dash":          {map[string]any{"bucket": "-abc"}, "bucket"},
		"empty part":            {map[string]any{"bucket": "a..b"}, "bucket"},
		"dotted too long":       {map[string]any{"bucket": strings.Repeat("a.", 111) + "a"}, "bucket"},
		"numeric bucket":        {map[string]any{"bucket": 42}, "bucket"},
		"key too large":         {map[string]any{"bucket": "t50-blobs", "credentials_json": big}, "credentials_json"},
		"key is an object":      {map[string]any{"bucket": "t50-blobs", "credentials_json": map[string]any{"type": "service_account"}}, "credentials_json"},
		"key is a number":       {map[string]any{"bucket": "t50-blobs", "credentials_json": 7}, "credentials_json"},
		"key is an array":       {map[string]any{"bucket": "t50-blobs", "credentials_json": []any{gcsMark}}, "credentials_json"},
		"key is true":           {map[string]any{"bucket": "t50-blobs", "credentials_json": true}, "credentials_json"},
		"key is null":           {map[string]any{"bucket": "t50-blobs", "credentials_json": nil}, "credentials_json"},
		"loose private_key":     {map[string]any{"bucket": "t50-blobs", "private_key": gcsMark}, "private_key"},
		"region":                {map[string]any{"bucket": "t50-blobs", "region": "europe-west1"}, "region"},
		"anonymous as string":   {map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": "true"}, "anonymous"},
		"anonymous no endpoint": {map[string]any{"bucket": "t50-blobs", "anonymous": true}, "anonymous"},
		"anonymous and key":     {map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true, "credentials_json": gcsKey(t)}, "anonymous"},
		"endpoint with path":    {map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu + "/x", "anonymous": true}, "endpoint"},
		"endpoint with query":   {map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu + "?a=1", "anonymous": true}, "endpoint"},
		"endpoint fragment":     {map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu + "#f", "anonymous": true}, "endpoint"},
		"endpoint userinfo":     {map[string]any{"bucket": "t50-blobs", "endpoint": "http://u:p@fake-gcs.t50.test:4443", "anonymous": true}, "endpoint"},
		"not json":              {map[string]any{"bucket": "t50-blobs", "credentials_json": gcsMark + " not json"}, "credentials_json"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs", map[string]any{"name": "t50-bad", "config": tc.config})
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, errorOf(t, rec), tc.key)
			assertNoGCSSecret(t, rec.Body.String())
			_, err := m.blobs.Get(context.Background(), "t50-bad")
			assert.Error(t, err, "nothing is created")
		})
	}
	for _, bucket := range []string{"t50-blobs", "a_b-c", "a.b.c"} {
		rec := do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs", map[string]any{
			"name": "t50-ok-" + bucket, "config": map[string]any{"bucket": bucket, "endpoint": gcsEmu, "anonymous": true}})
		assert.Equal(t, http.StatusCreated, rec.Code, bucket)
	}
	assert.Empty(t, m.fake.recorded())
}

// Spec 50, R2 (k): nothing outside the four keys reaches a config every
// authenticated reader is served.
func TestBlobStore_GCS_UnknownKey_400(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle, gcsStore("t50-anon", map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true}))
	for _, key := range []string{"private_key", "skip_tls_verify", "project_id", "path"} {
		rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-anon",
			map[string]any{"config": map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true, key: gcsMark}})
		require.Equal(t, http.StatusBadRequest, rec.Code, key)
		assert.Contains(t, errorOf(t, rec), key)
		assertNoGCSSecret(t, rec.Body.String())
	}
	got, _ := m.blobs.Get(context.Background(), "t50-anon")
	assert.Equal(t, map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true}, got.Config)
}

// Spec 50, CA1 and R1: the row's type wins over the URL's — an edit through
// the s3 route of a gcs store is validated as gcs.
func TestBlobStore_GCS_Update_TypeFromRowNotURL(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle, gcsStore("t50-gcs", map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true}))
	rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/s3/t50-gcs",
		map[string]any{"config": map[string]any{"bucket": "", "endpoint": gcsEmu, "anonymous": true}})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, errorOf(t, rec), "bucket")
	got, _ := m.blobs.Get(context.Background(), "t50-gcs")
	assert.Equal(t, "gcs", got.Type)
	assert.Equal(t, "t50-blobs", got.Config["bucket"])
}

// Spec 50, CA3 and R2 (b): a credential that is not a string is refused
// before the merge, which would otherwise drop the stored key in silence and
// turn the store into an ADC store.
func TestBlobStore_GCS_Update_NonStringCredential_400_KeepsStored(t *testing.T) {
	key := gcsKey(t)
	m := mountGCSBlobStores(t, gcsPolicyGoogle, gcsStore("t50-json", map[string]any{"bucket": "t50-blobs", "credentials_json": key}))
	for _, v := range []any{map[string]any{"type": "service_account"}, nil, 1, []any{}, false} {
		rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json",
			map[string]any{"config": map[string]any{"bucket": "t50-blobs", "credentials_json": v}})
		require.Equal(t, http.StatusBadRequest, rec.Code, "%v", v)
		assert.Contains(t, errorOf(t, rec), "credentials_json")
	}
	got, _ := m.blobs.Get(context.Background(), "t50-json")
	assert.Equal(t, key, got.Config["credentials_json"])
	assert.Equal(t, storage.GCSModeJSON, storage.GCSMode(got.Config))
}

// Spec 50, CA6 (d), C17 and PD2: with the provider off, an ADC store can
// still have its quota changed, and an edit that resends bucket and endpoint
// unchanged goes through; changing the endpoint is held to the policy.
func TestBlobStore_GCS_Update_QuotaOnly_PolicyDisabled_200(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyOff, gcsStore("t50-adc", map[string]any{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com"}))
	quota := int64(1 << 30)
	rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-adc", map[string]any{"quotaBytes": quota})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-adc", map[string]any{"quotaBytes": quota,
		"config": map[string]any{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com"}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// A row that was never valid (written by SQL, restored) keeps its quota
	// edits: without config nothing is validated.
	m2 := mountGCSBlobStores(t, gcsPolicyOff, gcsStore("t50-bad", map[string]any{"bucket": "ab"}))
	rec = do(t, m2.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-bad", map[string]any{"quotaBytes": quota})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got, _ := m2.blobs.Get(context.Background(), "t50-bad")
	assert.Equal(t, map[string]any{"bucket": "ab"}, got.Config)
	assert.Zero(t, m.tokens.Fetches())
	assert.Empty(t, m.fake.recorded())
}

func TestBlobStore_GCS_Update_ChangeEndpoint_PolicyDisabled_400(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyOff, gcsStore("t50-adc", map[string]any{"bucket": "t50-blobs"}))
	for name, cfg := range map[string]map[string]any{
		"endpoint": {"bucket": "t50-blobs", "endpoint": "https://t50-gcs.googleapis.com"},
		"bucket":   {"bucket": "t50-other"},
	} {
		rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-adc", map[string]any{"config": cfg})
		require.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Contains(t, errorOf(t, rec), "outbound.cloud_auth.gcp.enabled", name)
	}
	got, _ := m.blobs.Get(context.Background(), "t50-adc")
	assert.Equal(t, map[string]any{"bucket": "t50-blobs"}, got.Config)
}

// Spec 50, R2 and E19: moving a key store to ADC by clearing the key counts
// as a change, so the endpoint it keeps is checked against the operator's
// list (here the default one, without storage.googleapis.com).
func TestBlobStore_GCS_Update_JSONToADC_KeepsEndpoint_Validated(t *testing.T) {
	key := gcsKey(t)
	m := mountGCSBlobStores(t, gcsPolicyDflt, gcsStore("t50-json", map[string]any{"bucket": "t50-blobs", "credentials_json": key}))
	rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json",
		map[string]any{"config": map[string]any{"bucket": "t50-blobs", "endpoint": "", "credentials_json": ""}})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, errorOf(t, rec), "outbound.cloud_auth.gcp.allowed_hosts")
	got, _ := m.blobs.Get(context.Background(), "t50-json")
	assert.Equal(t, key, got.Config["credentials_json"], "the refused edit leaves the key")

	// With the host listed the same edit goes through and the key is gone.
	m2 := mountGCSBlobStores(t, gcsPolicyGoogle, gcsStore("t50-json", map[string]any{"bucket": "t50-blobs", "credentials_json": key}))
	rec = do(t, m2.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json",
		map[string]any{"config": map[string]any{"bucket": "t50-blobs", "endpoint": "", "credentials_json": ""}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got, _ = m2.blobs.Get(context.Background(), "t50-json")
	assert.NotContains(t, got.Config, "credentials_json")
}

// Spec 50, CA7 and R4: no answer carries the key, the ones about the store
// say credentials_json_set; omitting the key keeps it, "" clears it and an
// echoed marker changes nothing.
func TestBlobStore_GCS_Responses_NeverContainSecret(t *testing.T) {
	key := gcsKey(t)
	m := mountGCSBlobStores(t, gcsPolicyGoogle)
	bodies := []string{}
	collect := func(rec *httptest.ResponseRecorder, want int) {
		t.Helper()
		require.Equal(t, want, rec.Code, rec.Body.String())
		bodies = append(bodies, rec.Body.String())
	}
	collect(do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
		map[string]any{"name": "t50-json", "config": map[string]any{"bucket": "t50-blobs", "credentials_json": key}}), http.StatusCreated)
	collect(do(t, m.r, http.MethodGet, "/service/rest/v1/blobstores/t50-json", nil), http.StatusOK)
	collect(do(t, m.r, http.MethodGet, "/service/rest/v1/blobstores", nil), http.StatusOK)
	collect(do(t, m.r, http.MethodGet, "/api/v1/blob-stores/t50-json/usage", nil), http.StatusOK)
	collect(do(t, m.r, http.MethodPost, "/api/v1/blobstores/recompute-usage", nil), http.StatusOK)
	collect(do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json", map[string]any{"quotaBytes": 1 << 20}), http.StatusOK)
	for _, b := range bodies {
		assertNoGCSSecret(t, b)
		assert.NotContains(t, b, gcsSAEmail)
		assert.Contains(t, b, `"credentials_json_set":true`)
	}
	var detail domain.BlobStore
	require.NoError(t, json.Unmarshal([]byte(bodies[1]), &detail))
	assert.Equal(t, map[string]any{"bucket": "t50-blobs", "credentials_json_set": true}, detail.Config)
	got, _ := m.blobs.Get(context.Background(), "t50-json")
	assert.Equal(t, key, got.Config["credentials_json"], "a quota edit keeps the key")

	rec := do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json",
		map[string]any{"config": map[string]any{"bucket": "t50-blobs", "credentials_json_set": false}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got, _ = m.blobs.Get(context.Background(), "t50-json")
	assert.Equal(t, key, got.Config["credentials_json"], "an echoed marker changes nothing")

	rec = do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json",
		map[string]any{"config": map[string]any{"bucket": "t50-blobs", "credentials_json": ""}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "credentials_json_set")
	got, _ = m.blobs.Get(context.Background(), "t50-json")
	assert.NotContains(t, got.Config, "credentials_json")
}

// Spec 50, CA4: a hostile key or endpoint is refused before anything is
// contacted — the URLs it names, the token endpoint, the bucket.
func TestBlobStore_GCS_TestConnection_InvalidConfig_OkFalse_NoNetwork(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle)
	lst, hits := countingServer(t)
	cases := map[string]map[string]any{
		"not json":         {"bucket": "t50-blobs", "credentials_json": gcsMark + " {"},
		"external_account": {"bucket": "t50-blobs", "credentials_json": `{"type":"external_account","token_url":"` + lst.URL + `/t","credential_source":{"url":"` + lst.URL + `/s"}}`},
		"authorized_user":  {"bucket": "t50-blobs", "credentials_json": `{"type":"authorized_user","client_secret":"` + gcsMark + `"}`},
		"web section":      {"bucket": "t50-blobs", "credentials_json": gcsKey(t, `"web":{"token_uri":"`+lst.URL+`/t"}`)},
		"TOKEN_URI":        {"bucket": "t50-blobs", "credentials_json": gcsKey(t, `"TOKEN_URI":"`+lst.URL+`/t"`)},
		"token_uri":        {"bucket": "t50-blobs", "credentials_json": gcsKey(t, `"token_uri":"`+lst.URL+`/t"`)},
		"universe_domain":  {"bucket": "t50-blobs", "credentials_json": gcsKey(t, `"universe_domain":"`+strings.TrimPrefix(lst.URL, "http://")+`"`)},
		"adc on listener":  {"bucket": "t50-blobs", "endpoint": lst.URL},
		"key on listener":  {"bucket": "t50-blobs", "endpoint": lst.URL, "credentials_json": gcsKey(t)},
		"key userinfo":     {"bucket": "t50-blobs", "endpoint": "https://x.googleapis.com@" + strings.TrimPrefix(lst.URL, "http://"), "credentials_json": gcsKey(t)},
		"key on :8443":     {"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com:8443", "credentials_json": gcsKey(t)},
		"key look-alike":   {"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com.attacker.example", "credentials_json": gcsKey(t)},
		"key object":       {"bucket": "t50-blobs", "credentials_json": map[string]any{"type": "service_account"}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			ok, msg := testResult(t, do(t, m.r, http.MethodPost, "/api/v1/blobstores/test", map[string]any{"type": "gcs", "config": cfg}))
			assert.False(t, ok)
			assert.NotEmpty(t, msg)
			assert.NotContains(t, msg, gcsMark)
			assert.NotContains(t, msg, lst.URL)
		})
	}
	assert.Zero(t, hits.Load(), "the listener is never contacted")
	assert.Empty(t, m.fake.recorded(), "nor Google")
	assert.Zero(t, m.tokens.Fetches(), "nor the ADC")
}

// Spec 50, CA9 and R6: a reachable bucket is ok; a missing bucket, a refused
// permission and a refused key give distinct messages, each the fixed text
// of its class — the denied one names the key's own service account and
// nothing Google wrote.
func TestBlobStore_GCS_TestConnection_Classes(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle)
	key := gcsKey(t)
	run := func(cfg map[string]any) (bool, string) {
		return testResult(t, do(t, m.r, http.MethodPost, "/api/v1/blobstores/test", map[string]any{"type": "gcs", "config": cfg}))
	}

	ok, msg := run(map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true})
	assert.True(t, ok, msg)
	ok, msg = run(map[string]any{"bucket": "t50-blobs", "credentials_json": key})
	assert.True(t, ok, msg)
	ok, msg = run(map[string]any{"bucket": "t50-blobs"})
	assert.True(t, ok, msg)
	assert.Equal(t, 1, m.tokens.Fetches(), "ADC asks cloudauth once (cached)")

	m.fake.setMode("missing")
	ok, missing := run(map[string]any{"bucket": "t50-missing", "credentials_json": key})
	assert.False(t, ok)
	assert.Contains(t, missing, "bucket does not exist")

	m.fake.setMode("denied")
	ok, denied := run(map[string]any{"bucket": "t50-blobs", "credentials_json": key})
	assert.False(t, ok)
	assert.Contains(t, denied, "access denied")
	assert.Contains(t, denied, gcsSAEmail, "PD11: the key's own service account, for IAM")
	assert.NotContains(t, denied, "storage.objects.list", "nothing Google wrote")

	m.fake.setMode("badkey")
	ok, badKey := run(map[string]any{"bucket": "t50-blobs", "credentials_json": key})
	assert.False(t, ok)
	assert.Contains(t, badKey, "credentials")

	// No ADC: a fresh token source (empty cache) that fails.
	m.fake.setMode("")
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	ok, noADC := run(map[string]any{"bucket": "t50-blobs"})
	assert.False(t, ok)
	assert.Contains(t, noADC, "credentials")

	assert.Len(t, map[string]bool{missing: true, denied: true, badKey: true}, 3, "distinct messages")
	for _, msg := range []string{missing, denied, badKey, noADC} {
		assertNoGCSSecret(t, msg)
		assert.NotContains(t, msg, "credentials_json")
	}
}

// Spec 50, CA9 (f) and C20: an ADC token that never comes ends the test
// within the 5 s budget, with the generic credential message.
func TestBlobStore_GCS_TestConnection_HungToken_Within6s(t *testing.T) {
	m := mountGCSBlobStores(t, gcsPolicyGoogle)
	m.tokens.Hang()
	start := time.Now()
	ok, msg := testResult(t, do(t, m.r, http.MethodPost, "/api/v1/blobstores/test",
		map[string]any{"type": "gcs", "config": map[string]any{"bucket": "t50-blobs"}}))
	assert.Less(t, time.Since(start), 6*time.Second)
	assert.False(t, ok)
	assert.Contains(t, msg, "credential")
	assert.Empty(t, m.fake.recorded(), "the bucket is never reached without a token")
}

// Spec 50, CA21, CA38 and R13: deleting a store drops the registry's
// instance — every type, not only gcs — so the next resolve builds a new
// one; 100 deletes of resolved gcs stores leave no goroutines behind.
func TestBlobStore_GCS_Delete_InvalidatesRegistry(t *testing.T) {
	anon := map[string]any{"bucket": "t50-blobs", "endpoint": gcsEmu, "anonymous": true}
	local := map[string]any{"path": t.TempDir()}
	m := mountGCSBlobStores(t, gcsPolicyGoogle, gcsStore("t50-gcs", anon),
		&domain.BlobStore{ID: "id-t50-local", Name: "t50-local", Type: "local", Config: local})
	ctx := context.Background()
	for _, bs := range []*domain.BlobStore{gcsStore("t50-gcs", anon), {ID: "id-t50-local", Name: "t50-local", Type: "local", Config: local}} {
		desc := storage.BlobStoreDescriptor{ID: bs.ID, Type: bs.Type, Config: bs.Config}
		first, err := m.reg.Get(ctx, desc)
		require.NoError(t, err)
		again, err := m.reg.Get(ctx, desc)
		require.NoError(t, err)
		require.Same(t, first, again, "cached")

		rec := do(t, m.r, http.MethodDelete, "/service/rest/v1/blobstores/"+bs.Name, nil)
		require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
		after, err := m.reg.Get(ctx, desc)
		require.NoError(t, err)
		assert.NotSame(t, first, after, "%s: the deleted store's instance is not served again", bs.Type)
	}

	runtime.GC()
	base := runtime.NumGoroutine()
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("t50-gcs-%d", i)
		bs := gcsStore(name, anon)
		require.NoError(t, m.blobs.Create(ctx, bs))
		_, err := m.reg.Get(ctx, storage.BlobStoreDescriptor{ID: bs.ID, Type: "gcs", Config: anon})
		require.NoError(t, err)
		rec := do(t, m.r, http.MethodDelete, "/service/rest/v1/blobstores/"+name, nil)
		require.Equal(t, http.StatusNoContent, rec.Code)
	}
	assert.Eventually(t, func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= base+10
	}, 5*time.Second, 50*time.Millisecond, "goroutines back near %d", base)
}

// Spec 50, CA33 by handler: with storage.googleapis.com listed by the
// operator, an ADC store on any look-alike endpoint is refused on create,
// edit (JSON→ADC included) and test, and nothing is contacted; the public
// endpoint, written three ways, is accepted. With the default list or the
// provider off, even the empty endpoint is refused, naming the setting.
func TestBlobStore_GCS_HostileEndpoints(t *testing.T) {
	lst, hits := countingServer(t)
	hostile := []string{
		"https://storage.googleapis.com.attacker.example",
		"https://attacker.example#@storage.googleapis.com",
		"https://user@storage.googleapis.com",
		"https://storage.googleapis.com:8443",
		"https://storage.googleapis.com:",
		" https://STORAGE.googleapis.com ",
		"https://[::1]",
		"https://169.254.169.254",
		"https://2130706433",
		lst.URL,
		strings.Replace(lst.URL, "http://", "https://", 1),
		"http://storage.googleapis.com",
		"https://storage.googleapis.com/x",
		"https://storage.googleapis.com?a=1",
		"https://storage.googleapis.com#f",
	}
	key := gcsKey(t)
	m := mountGCSBlobStores(t, gcsPolicyGoogle, gcsStore("t50-json", map[string]any{"bucket": "t50-blobs", "credentials_json": key}))
	for _, ep := range hostile {
		cfg := map[string]any{"bucket": "t50-blobs", "endpoint": ep}
		rec := do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs", map[string]any{"name": "t50-adc", "config": cfg})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "create %q", ep)
		rec = do(t, m.r, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-json",
			map[string]any{"config": map[string]any{"bucket": "t50-blobs", "endpoint": ep, "credentials_json": ""}})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "edit %q", ep)
		ok, _ := testResult(t, do(t, m.r, http.MethodPost, "/api/v1/blobstores/test", map[string]any{"type": "gcs", "config": cfg}))
		assert.False(t, ok, "test %q", ep)
		for _, body := range []string{rec.Body.String()} {
			assert.NotContains(t, body, lst.URL)
		}
	}
	_, err := m.blobs.Get(context.Background(), "t50-adc")
	assert.Error(t, err, "nothing created")
	got, _ := m.blobs.Get(context.Background(), "t50-json")
	assert.Equal(t, key, got.Config["credentials_json"], "nothing changed")
	assert.Zero(t, hits.Load())
	assert.Empty(t, m.fake.recorded())
	assert.Zero(t, m.tokens.Fetches())

	for i, ep := range []string{"", "https://storage.googleapis.com", "https://storage.googleapis.com:443"} {
		rec := do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
			map[string]any{"name": fmt.Sprintf("t50-ok-%d", i), "config": map[string]any{"bucket": "t50-blobs", "endpoint": ep}})
		assert.Equal(t, http.StatusCreated, rec.Code, "%q: %s", ep, rec.Body.String())
	}

	// A pkg.dev host the operator did not list (here only one region is).
	m3 := mountGCSBlobStores(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"europe-west1-docker.pkg.dev", "storage.googleapis.com"}})
	rec := do(t, m3.r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
		map[string]any{"name": "t50-adc", "config": map[string]any{"bucket": "t50-blobs", "endpoint": "https://us-docker.pkg.dev"}})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, errorOf(t, rec), "outbound.cloud_auth.gcp.allowed_hosts")

	for name, pol := range map[string]cloudauth.Policy{"default list": gcsPolicyDflt, "provider off": gcsPolicyOff} {
		m := mountGCSBlobStores(t, pol)
		rec := do(t, m.r, http.MethodPost, "/service/rest/v1/blobstores/gcs",
			map[string]any{"name": "t50-adc", "config": map[string]any{"bucket": "t50-blobs", "endpoint": ""}})
		require.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Contains(t, errorOf(t, rec), "outbound.cloud_auth.gcp.", name)
	}
}
