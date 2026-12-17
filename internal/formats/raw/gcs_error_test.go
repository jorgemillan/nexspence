package raw_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	gcs "cloud.google.com/go/storage"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
	"github.com/nexspence-oss/nexspence/internal/formats/raw"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// These tests install the gcs transport hook, the cloudauth policy and a
// fake ADC source, all process-wide: none runs in parallel. Every gcs
// request ends in rawGCS; nothing leaves the process.

const (
	rawMark    = "T50-SECRET-MARK"
	rawSAEmail = "t50-sa@t50-project.iam.gserviceaccount.com"
)

var (
	rawKeyOnce sync.Once
	rawKeyPEM  string
)

// rawSAKey is a service account key with a key made for this test binary,
// the marker in private_key_id and a recognizable client_email.
func rawSAKey(t *testing.T) string {
	t.Helper()
	rawKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		rawKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	pk, _ := json.Marshal(rawKeyPEM)
	return `{"type":"service_account","private_key_id":"` + rawMark + `-kid","private_key":` + string(pk) +
		`,"client_email":"` + rawSAEmail + `"}`
}

// rawGCS answers under the gate like Google: tokens, an empty bucket that
// takes uploads, or — per mode — a refused permission ("denied", whose
// message names the account and carries the marker, as Google's would name
// the account) or a missing bucket ("missing").
type rawGCS struct {
	mode atomic.Value
	hits atomic.Int32
}

func installRawGCS(t *testing.T) *rawGCS {
	t.Helper()
	f := &rawGCS{}
	f.mode.Store("")
	t.Cleanup(storage.SetGCSTransportForTest(f))
	return f
}

func (f *rawGCS) RoundTrip(req *http.Request) (*http.Response, error) {
	f.hits.Add(1)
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
	p := req.URL.Path
	switch {
	case req.URL.Host == "oauth2.googleapis.com":
		_, _ = rec.WriteString(`{"access_token":"t52-tok-key-1","token_type":"Bearer","expires_in":3600}`)
	case mode == "denied":
		apiErr(http.StatusForbidden, "forbidden", rawSAEmail+" does not have storage.objects.create access. "+rawMark+" t52-detail-1")
	case mode == "missing":
		apiErr(http.StatusNotFound, "notFound", "The specified bucket does not exist.")
	case strings.HasPrefix(p, "/upload/"):
		_, _ = rec.WriteString(`{"kind":"storage#object","bucket":"t50-blobs","name":"x","size":"7","generation":"1","metageneration":"1"}`)
	case strings.HasSuffix(p, "/o") && req.Method == http.MethodGet:
		_, _ = rec.WriteString(`{"kind":"storage#objects","items":[]}`)
	default:
		apiErr(http.StatusNotFound, "notFound", "No such object")
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// rawSecrets are what an artifact client must never read in a gcs failure.
var rawSecrets = []string{rawMark, rawSAEmail, "t52-tok-", "t52-detail-", "BEGIN PRIVATE KEY", "private_key_id",
	"credentials_json", "endpoint", "outbound.cloud_auth", "allowed_hosts", "googleapi"}

func assertNoRawSecret(t *testing.T, body string) {
	t.Helper()
	for _, s := range rawSecrets {
		assert.NotContains(t, body, s)
	}
}

func rawRouter(d formats.Deps) *gin.Engine {
	r := gin.New()
	r.Any("/repository/:repoName/*path", raw.New(d).ServeHTTP)
	return r
}

func rawDo(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// rawS3Codes is what the raw handler answers, for the same PUT and GET,
// when an S3 store refuses access: the codes a gcs store must keep.
func rawS3Codes(t *testing.T) (put, get int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<Error><Code>AccessDenied</Code><Message>denied</Message></Error>`)
	}))
	t.Cleanup(srv.Close)
	s3, err := storage.NewS3BlobStore(context.Background(), storage.S3Options{Bucket: "b", Region: "us-east-1",
		Endpoint: srv.URL, AccessKeyID: "a", SecretAccessKey: "s", ForcePathStyle: true})
	require.NoError(t, err)
	assets := testutil.NewAssetRepo()
	d := formats.Deps{Repos: testutil.NewRepoRepo(testutil.SimpleRepo("raw-s3", "raw")), Blobs: testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(), Assets: assets, BlobStore: s3}
	r := rawRouter(d)
	put = rawDo(r, http.MethodPut, "/repository/raw-s3/f.txt", "payload").Code
	require.NoError(t, assets.Create(context.Background(), &domain.Asset{ID: "a-s3", Repository: "raw-s3",
		Path: "g.txt", BlobKey: "k", SizeBytes: 7}))
	get = rawDo(r, http.MethodGet, "/repository/raw-s3/g.txt", "").Code
	return put, get
}

// Spec 50, CA37 and R25: a gcs store's refusal reaches an artifact client as
// the fixed text of its class — no key, no service account, no token, no
// word of Google's answer, no config key — with the code S3 gives for the
// same failure.
func TestRawHandler_GCSErrorDoesNotExposeSecrets(t *testing.T) {
	cloudauthtest.Configure(t, cloudauth.Policy{})
	fake := installRawGCS(t)
	store, err := storage.NewGCSBlobStore(context.Background(), storage.GCSOptions{Bucket: "t50-blobs", CredentialsJSON: rawSAKey(t)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	assets := testutil.NewAssetRepo()
	d := formats.Deps{Repos: testutil.NewRepoRepo(testutil.SimpleRepo("raw-gcs", "raw")), Blobs: testutil.NewBlobStoreRepo(),
		Components: testutil.NewComponentRepo(), Assets: assets, BlobStore: store}
	r := rawRouter(d)
	s3Put, s3Get := rawS3Codes(t)
	t.Logf("s3 refusing access: PUT %d, GET %d", s3Put, s3Get)

	require.Equal(t, http.StatusCreated, rawDo(r, http.MethodPut, "/repository/raw-gcs/ok.txt", "payload").Code)

	fake.mode.Store("denied")
	put := rawDo(r, http.MethodPut, "/repository/raw-gcs/f.txt", "payload")
	assert.Equal(t, s3Put, put.Code, put.Body.String())
	assert.Contains(t, put.Body.String(), "access denied")
	assertNoRawSecret(t, put.Body.String())

	get := rawDo(r, http.MethodGet, "/repository/raw-gcs/ok.txt", "")
	assert.Equal(t, s3Get, get.Code, get.Body.String())
	assertNoRawSecret(t, get.Body.String())
}

// Spec 50, CA37 and CA36 (f): a repository on a gcs store the registry
// cannot open — its bucket is gone, or the operator's policy no longer lets
// its ADC token out — fails the same way, with the store's fixed text, and
// the cause stays reachable for errors.Is/As. The closed gate asks for no
// token and sends nothing.
func TestRawHandler_GCSRegistryFailures_NoSecrets(t *testing.T) {
	cases := map[string]struct {
		policy cloudauth.Policy
		config map[string]any
		mode   string
		text   string
		cause  error
	}{
		"bucket missing": {cloudauth.Policy{}, map[string]any{"bucket": "t50-missing", "credentials_json": rawSAKey(t)},
			"missing", "bucket does not exist", gcs.ErrBucketNotExist},
		"gate closed": {cloudauth.Policy{AllowedHosts: []string{"*.pkg.dev", "storage.googleapis.com"}},
			map[string]any{"bucket": "t50-blobs"}, "", "destination blocked by the outbound policy", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cloudauthtest.Configure(t, tc.policy)
			tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
			fake := installRawGCS(t)
			fake.mode.Store(tc.mode)

			storeID := "id-t50-gcs"
			repo := testutil.SimpleRepo("raw-gcs", "raw")
			repo.BlobStoreID = &storeID
			blobs := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: storeID, Name: "t50-gcs", Type: "gcs", Config: tc.config})
			d := formats.Deps{Repos: testutil.NewRepoRepo(repo), Blobs: blobs, Components: testutil.NewComponentRepo(),
				Assets: testutil.NewAssetRepo(), BlobStore: testutil.NewBlobStore(), Registry: storage.NewRegistry(testutil.NewBlobStore())}

			put := rawDo(rawRouter(d), http.MethodPut, "/repository/raw-gcs/f.txt", "payload")
			assert.Equal(t, http.StatusInternalServerError, put.Code)
			assert.Contains(t, put.Body.String(), tc.text)
			assertNoRawSecret(t, put.Body.String())

			_, _, _, err := base.ResolveBlobStore(context.Background(), d, repo)
			require.Error(t, err)
			var gerr *storage.GCSError
			assert.True(t, errors.As(err, &gerr), "%T", err)
			assert.ErrorIs(t, err, base.ErrBlobStoreUnavailable)
			if tc.cause != nil {
				assert.ErrorIs(t, err, tc.cause)
			} else {
				assert.Zero(t, tokens.Fetches(), "no token is asked for")
				assert.Zero(t, fake.hits.Load(), "nothing is sent")
			}
		})
	}
}
