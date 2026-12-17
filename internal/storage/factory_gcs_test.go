package storage_test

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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nexspencecfg "github.com/nexspence-oss/nexspence/internal/config"
	"github.com/nexspence-oss/nexspence/internal/storage"
)

var (
	factoryKeyOnce sync.Once
	factoryKeyPEM  string
)

// factorySAKey is a service account key, with a key made for this test
// binary and the marker in private_key_id.
func factorySAKey(t *testing.T) string {
	t.Helper()
	factoryKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		factoryKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	pk, _ := json.Marshal(factoryKeyPEM)
	return `{"type":"service_account","private_key_id":"T50-SECRET-MARK-kid","private_key":` + string(pk) +
		`,"client_email":"t50-sa@t50-project.iam.gserviceaccount.com"}`
}

// missingBucketGCS answers like Google for a bucket that does not exist:
// a token for any assertion, and 404 to the listing. It runs under the gate
// (SetGCSTransportForTest), so nothing leaves the process.
type missingBucketGCS struct{ hits []string }

func (m *missingBucketGCS) RoundTrip(req *http.Request) (*http.Response, error) {
	m.hits = append(m.hits, req.Method+" "+req.URL.Host+req.URL.Path)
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
		_, _ = fmt.Fprint(rec, `{"error":{"code":404,"message":"The specified bucket does not exist. T50-SECRET-MARK","errors":[{"reason":"notFound"}]}}`)
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// Spec 50, R19: default_type=gcs without a bucket names the setting.
func TestNewBlobStoreFromConfig_GCS_MissingBucket(t *testing.T) {
	cfg := &nexspencecfg.Config{}
	cfg.Storage.DefaultType = "gcs"
	cfg.Storage.GCS.Anonymous = true
	cfg.Storage.GCS.Endpoint = "http://fake-gcs.t50.test"
	_, err := storage.NewBlobStoreFromConfig(context.Background(), cfg)
	require.Error(t, err)
	assert.Equal(t, "storage.gcs.bucket is required when default_type=gcs", err.Error())
}

// Spec 50, CA39 (unit): the default store's probe failing with a key that
// carries the marker returns the bucket class's fixed text — no marker, no
// token, nothing Google wrote — and keeps the cause for errors.Is/As.
func TestNewBlobStoreFromConfig_GCS_ProbeFails_NoMarker(t *testing.T) {
	fake := &missingBucketGCS{}
	t.Cleanup(storage.SetGCSTransportForTest(fake))

	cfg := &nexspencecfg.Config{}
	cfg.Storage.DefaultType = "gcs"
	cfg.Storage.GCS.Bucket = "t50-missing"
	cfg.Storage.GCS.CredentialsJSON = factorySAKey(t)
	bs, err := storage.NewBlobStoreFromConfig(context.Background(), cfg)
	require.Error(t, err)
	assert.True(t, bs == nil, "no half-built store, not even a typed nil")

	var gerr *storage.GCSError
	require.True(t, errors.As(err, &gerr), "%T", err)
	assert.Equal(t, "bucket_not_found", gerr.Kind())
	for _, secret := range []string{"T50-SECRET-MARK", "t50-key-tok", "PRIVATE KEY", "credentials_json", "t50-sa@"} {
		assert.NotContains(t, err.Error(), secret)
	}
	require.Contains(t, strings.Join(fake.hits, "\n"), "GET storage.googleapis.com/storage/v1/b/t50-missing/o",
		"the probe is an object listing on the configured bucket")
}
