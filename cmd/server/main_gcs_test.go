package main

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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/config"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/logger"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

func testGCSConfig() config.GCSConfig {
	return config.GCSConfig{Bucket: "t50-blobs", Endpoint: "http://fake-gcs:4443", Anonymous: true}
}

func untouchedSeeds() *testutil.BlobStoreRepo {
	return testutil.NewBlobStoreRepo(
		&domain.BlobStore{ID: "bs-default", Name: "default", Type: "local", Config: map[string]any{"path": "./data/blobs/default"}},
		&domain.BlobStore{ID: "bs-docker", Name: "docker", Type: "local", Config: map[string]any{"path": "./data/blobs/docker"}},
	)
}

func noRefs() azureBlobStoreReferences {
	return azureBlobStoreReferences{repositories: testutil.NewRepoRepo(), assets: testutil.NewAssetRepo()}
}

func reconcileGCS(t *testing.T, blobs *testutil.BlobStoreRepo, refs azureBlobStoreReferences, gcs config.GCSConfig) error {
	t.Helper()
	return reconcileGCSBlobStoresWithReferences(context.Background(), blobs, refs, "./data/blobs", gcs, nil, logger.New("error", "json"))
}

func assertGCSStore(t *testing.T, bs *domain.BlobStore, gcs config.GCSConfig) {
	t.Helper()
	require.NotNil(t, bs)
	assert.Equal(t, "gcs", bs.Type)
	assert.Equal(t, desiredGCSConfig(gcs), bs.Config)
}

// Spec 50, CA40: unused seed stores become gcs stores.
func TestReconcileGCSBlobStores_ConvertsUntouchedSeed(t *testing.T) {
	gcs := testGCSConfig()
	blobs := untouchedSeeds()
	require.NoError(t, reconcileGCS(t, blobs, noRefs(), gcs))

	def, _ := blobs.Get(context.Background(), "default")
	assertGCSStore(t, def, gcs)
	assert.Equal(t, "bs-default", def.ID, "the seed keeps its identity")
	dock, _ := blobs.Get(context.Background(), "docker")
	assertGCSStore(t, dock, gcs)
}

func TestReconcileGCSBlobStores_CreatesMissing(t *testing.T) {
	gcs := testGCSConfig()
	blobs := testutil.NewBlobStoreRepo(
		&domain.BlobStore{ID: "bs-default", Name: "default", Type: "local", Config: map[string]any{"path": "./data/blobs/default"}},
	)
	require.NoError(t, reconcileGCS(t, blobs, noRefs(), gcs))

	dock, err := blobs.Get(context.Background(), "docker")
	require.NoError(t, err)
	assertGCSStore(t, dock, gcs)
}

// A second start with the same settings writes nothing: the reconciled row
// is the one the first run stored.
func TestReconcileGCSBlobStores_Idempotent(t *testing.T) {
	gcs := testGCSConfig()
	blobs := untouchedSeeds()
	require.NoError(t, reconcileGCS(t, blobs, noRefs(), gcs))
	first, _ := blobs.Get(context.Background(), "default")

	require.NoError(t, reconcileGCS(t, blobs, noRefs(), gcs))
	second, _ := blobs.Get(context.Background(), "default")
	assert.Same(t, first, second, "an already reconciled seed is not rewritten")
}

// Spec 50, CA40: a seed with repositories, assets or used bytes does not
// change target; the start fails with a message that says why, and nothing
// is written, the other seed included.
func TestReconcileGCSBlobStores_OccupiedSeedRejectedWithoutMutation(t *testing.T) {
	for name, refs := range map[string]func(*domain.BlobStore) azureBlobStoreReferences{
		"repository": func(*domain.BlobStore) azureBlobStoreReferences {
			id := "bs-default"
			return azureBlobStoreReferences{
				repositories: testutil.NewRepoRepo(&domain.Repository{ID: "repo-1", Name: "maven-hosted", BlobStoreID: &id}),
				assets:       testutil.NewAssetRepo(),
			}
		},
		"used bytes": func(bs *domain.BlobStore) azureBlobStoreReferences {
			bs.UsedBytes = 42
			return noRefs()
		},
	} {
		t.Run(name, func(t *testing.T) {
			blobs := untouchedSeeds()
			def, _ := blobs.Get(context.Background(), "default")
			err := reconcileGCS(t, blobs, refs(def), testGCSConfig())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "refusing automatic GCS blob-store target change")
			assert.Contains(t, err.Error(), `"default" is already used or referenced`)

			def, _ = blobs.Get(context.Background(), "default")
			assert.Equal(t, "local", def.Type)
			assert.Equal(t, "./data/blobs/default", def.Config["path"])
			dock, _ := blobs.Get(context.Background(), "docker")
			assert.Equal(t, "local", dock.Type, "no partial change")
		})
	}
}

// An Azure seed (or any other target) is not moved to gcs either.
func TestReconcileGCSBlobStores_OtherTargetRejected(t *testing.T) {
	blobs := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: "bs-default", Name: "default", Type: "azure",
		Config: map[string]any{"container": "c", "account_name": "a"}})
	err := reconcileGCS(t, blobs, noRefs(), testGCSConfig())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "different storage target")
	got, _ := blobs.Get(context.Background(), "default")
	assert.Equal(t, "azure", got.Type)
}

// Rotating the service account key of an occupied gcs seed is allowed: the
// bucket is the same; a different bucket is a target change and is refused.
func TestReconcileGCSBlobStores_CredentialRotation(t *testing.T) {
	old := config.GCSConfig{Bucket: "t50-blobs", CredentialsJSON: `{"type":"service_account","private_key_id":"old"}`}
	rotated := old
	rotated.CredentialsJSON = `{"type":"service_account","private_key_id":"new"}`
	id := "bs-default"
	occupied := azureBlobStoreReferences{
		repositories: testutil.NewRepoRepo(&domain.Repository{ID: "repo-1", Name: "maven-hosted", BlobStoreID: &id}),
		assets:       testutil.NewAssetRepo(),
	}
	blobs := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: id, Name: "default", Type: "gcs", UsedBytes: 42, Config: desiredGCSConfig(old)})

	require.NoError(t, reconcileGCS(t, blobs, occupied, rotated))
	got, _ := blobs.Get(context.Background(), "default")
	assertGCSStore(t, got, rotated)
	assert.Equal(t, int64(42), got.UsedBytes)

	moved := rotated
	moved.Bucket = "t50-other"
	err := reconcileGCS(t, blobs, occupied, moved)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "different storage target")
	got, _ = blobs.Get(context.Background(), "default")
	assertGCSStore(t, got, rotated)
}

// The reconciled config holds only what the API would store: no empty
// endpoint, no empty credential, no anonymous:false. Otherwise every start
// would find the seed "different" and rewrite it.
func TestReconcileGCSBlobStores_DesiredOmitsEmptyKeys(t *testing.T) {
	assert.Equal(t, map[string]any{"bucket": "t50-blobs"}, desiredGCSConfig(config.GCSConfig{Bucket: "t50-blobs"}))
	assert.Equal(t, map[string]any{"bucket": "b", "endpoint": "http://e:1", "anonymous": true},
		desiredGCSConfig(config.GCSConfig{Bucket: "b", Endpoint: "http://e:1", Anonymous: true}))
	assert.Equal(t, map[string]any{"bucket": "b", "credentials_json": "{}"},
		desiredGCSConfig(config.GCSConfig{Bucket: "b", CredentialsJSON: "{}"}))

	// A seed stored with the same keys from the API side (endpoint "") is
	// the same target: reconciling it is a no-op write, not a refusal.
	blobs := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: "bs-default", Name: "default", Type: "gcs", UsedBytes: 1,
		Config: map[string]any{"bucket": "t50-blobs", "endpoint": ""}})
	require.NoError(t, reconcileGCS(t, blobs, noRefs(), config.GCSConfig{Bucket: "t50-blobs"}))
}

// countingTransport answers every request with 500 and counts them; it sits
// under the gcs gate, so a refused store must leave it at zero.
type countingTransport struct {
	mu   sync.Mutex
	hits []string
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.hits = append(c.hits, req.URL.Host)
	c.mu.Unlock()
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusInternalServerError)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func (c *countingTransport) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.hits)
}

// Spec 50, CA36 (f) for the startup sync: the seeds the sync writes never
// went through the handler. With an endpoint the operator's list does not
// hold, opening the store fails without asking for a token and without a
// request.
func TestReconcileGCSBlobStores_PersistedOffListDescriptor_NoToken(t *testing.T) {
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	tr := &countingTransport{}
	t.Cleanup(storage.SetGCSTransportForTest(tr))

	blobs := untouchedSeeds()
	require.NoError(t, reconcileGCS(t, blobs, noRefs(), config.GCSConfig{Bucket: "t50-blobs"}))
	def, _ := blobs.Get(context.Background(), "default")

	reg := storage.NewRegistry(nil)
	_, err := reg.Get(context.Background(), storage.BlobStoreDescriptor{ID: def.ID, Type: def.Type, Config: def.Config})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "destination blocked by the outbound policy")
	assert.Zero(t, tokens.Fetches(), "no token is asked for")
	assert.Zero(t, tr.count(), "no request leaves")
}

// bucketMissingTransport answers a gcs store's bucket listing with 404, and
// a token request with a token: the default store's bucket does not exist.
type bucketMissingTransport struct{}

func (bucketMissingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	if req.URL.Host == "oauth2.googleapis.com" {
		_, _ = rec.WriteString(`{"access_token":"t50-key-tok-1","token_type":"Bearer","expires_in":3600}`)
	} else {
		rec.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(rec, `{"error":{"code":404,"message":"The specified bucket does not exist.","errors":[{"reason":"notFound"}]}}`)
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// Spec 50, CA39 and R26: with storage.default_type=gcs and a bucket that
// does not exist, serve's pre-probe returns an error — serve runs it right
// after checkStartupSecurity, before the database or the router, so main
// exits 1 without a panic's stack trace. The error says what failed and
// carries nothing secret. (serve itself cannot run twice in one test binary:
// it configures process-wide upstream limits once; the stack check is CA39
// in the verifier's run.)
func TestServe_GCSPreProbeFails_ReturnsError(t *testing.T) {
	t.Cleanup(storage.SetGCSTransportForTest(bucketMissingTransport{}))

	for name, gcs := range map[string]string{
		"anonymous emulator":  "    endpoint: http://fake-gcs.t50.test:4443\n    anonymous: true\n",
		"service account key": "    credentials_json: '" + strings.ReplaceAll(cmdTestSAKey(t), "'", "''") + "'\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(""+
				"database:\n  dsn: \"postgres://u:p@127.0.0.1:1/db?sslmode=disable\"\n"+
				"auth:\n  jwt_secret: \"a-unique-production-secret-at-least-32b\"\n"+
				"storage:\n  default_type: gcs\n  gcs:\n    bucket: t50-missing\n"+gcs), 0o600))
			cfg, err := config.Load(path)
			require.NoError(t, err)

			err = probeDefaultGCSStore(context.Background(), cfg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "storage.default_type=gcs")
			assert.Contains(t, err.Error(), "bucket does not exist")
			for _, secret := range []string{"T50-SECRET-MARK", "t50-key-tok", "PRIVATE KEY", "private_key_id", "credentials_json"} {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

// The pre-probe is gcs only: any other default store is left to the router
// as before (Azure keeps its panic, I1).
func TestServe_PreProbe_OnlyForGCS(t *testing.T) {
	tr := &countingTransport{}
	t.Cleanup(storage.SetGCSTransportForTest(tr))
	cfg := &config.Config{}
	cfg.Storage.DefaultType = "azure"
	require.NoError(t, probeDefaultGCSStore(context.Background(), cfg))
	cfg.Storage.DefaultType = "local"
	require.NoError(t, probeDefaultGCSStore(context.Background(), cfg))
	assert.Zero(t, tr.count())
}

// A reachable bucket passes, and the probe's instance is closed.
func TestServe_GCSPreProbe_ReachableBucket(t *testing.T) {
	t.Cleanup(storage.SetGCSTransportForTest(emptyBucketTransport{}))
	cfg := &config.Config{}
	cfg.Storage.DefaultType = "gcs"
	cfg.Storage.GCS = config.GCSConfig{Bucket: "t50-blobs", Endpoint: "http://fake-gcs.t50.test:4443", Anonymous: true}
	require.NoError(t, probeDefaultGCSStore(context.Background(), cfg))
}

// emptyBucketTransport answers the bucket listing with no objects.
type emptyBucketTransport struct{}

func (emptyBucketTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	_, _ = rec.WriteString(`{"kind":"storage#objects","items":[]}`)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

var (
	cmdKeyOnce sync.Once
	cmdKeyPEM  string
)

// cmdTestSAKey is a service account key, with a key made for this test
// binary and the marker in private_key_id.
func cmdTestSAKey(t *testing.T) string {
	t.Helper()
	cmdKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		cmdKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	pk, _ := json.Marshal(cmdKeyPEM)
	return `{"type":"service_account","private_key_id":"T50-SECRET-MARK-kid","private_key":` + string(pk) +
		`,"client_email":"t50-sa@t50-project.iam.gserviceaccount.com"}`
}
