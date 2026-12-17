package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/nexspence-oss/nexspence/internal/config"
)

// These tests install the process-wide cloudauth policy through
// checkStartupSecurity (resetCloudAuth puts it back): none runs in parallel.

const gcsStartupMarker = "T50-SECRET-MARK"

// gcsStartupCfg is a secure config whose default blob store is gcs.
func gcsStartupCfg(gcs config.GCSConfig) *config.Config {
	cfg := secureCfg()
	cfg.Storage.DefaultType = "gcs"
	cfg.Storage.GCS = gcs
	return cfg
}

// countingListener counts the requests it gets: a check that refuses a
// config must never contact anything the config names.
func countingListener(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// Spec 50, CA28 and R19: a default gcs store on the server's ADC with the
// GCP provider off does not boot, and the error names the switch.
func TestCheckStartupSecurity_GCS_ADCDisabled_Refuses(t *testing.T) {
	resetCloudAuth(t)
	cfg := gcsStartupCfg(config.GCSConfig{Bucket: "t50-blobs"})
	cfg.Outbound.CloudAuth.GCP.AllowedHosts = []string{"*.pkg.dev", "storage.googleapis.com"}

	err := checkStartupSecurity(cfg, zap.NewNop().Sugar())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbound.cloud_auth.gcp.enabled")
}

// Spec 50, CA28 and CA34: with the provider on but the default host list
// (["*.pkg.dev"]), the public endpoint is refused and the error names
// storage.gcs.endpoint and allowed_hosts; a listed endpoint boots.
func TestCheckStartupSecurity_GCS_EndpointNotAllowed_Refuses(t *testing.T) {
	resetCloudAuth(t)
	cfg := gcsStartupCfg(config.GCSConfig{Bucket: "t50-blobs"})
	cfg.Outbound.CloudAuth.GCP.Enabled = true
	cfg.Outbound.CloudAuth.GCP.AllowedHosts = []string{"*.pkg.dev"}

	err := checkStartupSecurity(cfg, zap.NewNop().Sugar())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "storage.gcs.endpoint")
	assert.Contains(t, err.Error(), "outbound.cloud_auth.gcp.allowed_hosts")

	resetCloudAuth(t)
	cfg.Outbound.CloudAuth.GCP.AllowedHosts = []string{"*.pkg.dev", "storage.googleapis.com"}
	log, logs := observedLogger()
	require.NoError(t, checkStartupSecurity(cfg, log))
	infos := logs.FilterMessageSnippet("storage.gcs").All()
	require.Len(t, infos, 1)
	fields := infos[0].ContextMap()
	assert.Equal(t, "adc", fields["mode"])
	assert.Equal(t, "t50-blobs", fields["bucket"])
}

// Spec 50, CA28 and R2 (d): an external_account key does not boot, and
// nothing it names is contacted.
func TestCheckStartupSecurity_GCS_ExternalAccountJSON_Refuses(t *testing.T) {
	resetCloudAuth(t)
	srv, hits := countingListener(t)
	creds := `{"type":"external_account","audience":"` + gcsStartupMarker + `","subject_token_type":"x",` +
		`"token_url":"` + srv.URL + `/token","credential_source":{"url":"` + srv.URL + `/subject"}}`
	cfg := gcsStartupCfg(config.GCSConfig{Bucket: "t50-blobs", CredentialsJSON: creds})

	err := checkStartupSecurity(cfg, zap.NewNop().Sugar())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "storage.gcs.credentials_json")
	assert.NotContains(t, err.Error(), gcsStartupMarker)
	assert.NotContains(t, err.Error(), srv.URL)
	assert.Zero(t, hits.Load(), "the key's URLs are never contacted")
}

// Spec 50, R2 (e) at startup: anonymous access is for an emulator, so it
// needs an endpoint.
func TestCheckStartupSecurity_GCS_AnonymousWithoutEndpoint_Refuses(t *testing.T) {
	resetCloudAuth(t)
	cfg := gcsStartupCfg(config.GCSConfig{Bucket: "t50-blobs", Anonymous: true})

	err := checkStartupSecurity(cfg, zap.NewNop().Sugar())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "storage.gcs.anonymous")
}

// Spec 50, R2 (a) at startup: a bucket name GCS would refuse is named.
func TestCheckStartupSecurity_GCS_InvalidBucket_Refuses(t *testing.T) {
	resetCloudAuth(t)
	cfg := gcsStartupCfg(config.GCSConfig{Bucket: "", Endpoint: "http://fake-gcs:4443", Anonymous: true})

	err := checkStartupSecurity(cfg, zap.NewNop().Sugar())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "storage.gcs.bucket")
}

// Spec 50, CA28 and R5: no refusal repeats the credential, whatever is wrong
// with it, and neither does the log.
func TestCheckStartupSecurity_GCS_NoMarkerInError(t *testing.T) {
	for name, creds := range map[string]string{
		"not json":        gcsStartupMarker + ` {"type":"service_account"}`,
		"authorized_user": `{"type":"authorized_user","client_secret":"` + gcsStartupMarker + `"}`,
		"too large":       `{"type":"service_account","private_key":"` + strings.Repeat(gcsStartupMarker, 7000) + `"}`,
		"foreign token":   `{"type":"service_account","private_key_id":"` + gcsStartupMarker + `","token_uri":"https://` + gcsStartupMarker + `.example/token"}`,
	} {
		t.Run(name, func(t *testing.T) {
			resetCloudAuth(t)
			cfg := gcsStartupCfg(config.GCSConfig{Bucket: "t50-blobs", CredentialsJSON: creds})
			log, logs := observedLogger()

			err := checkStartupSecurity(cfg, log)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "storage.gcs.credentials_json")
			assert.NotContains(t, err.Error(), gcsStartupMarker)
			for _, e := range logs.All() {
				assert.NotContains(t, e.Message, gcsStartupMarker)
				for _, v := range e.ContextMap() {
					assert.NotContains(t, toString(v), gcsStartupMarker)
				}
			}
		})
	}
}

// A server whose default store is not gcs is not held to storage.gcs.*: the
// same keys, wrong as they are, change nothing for it (I8).
func TestCheckStartupSecurity_GCS_IgnoredUnlessDefaultType(t *testing.T) {
	resetCloudAuth(t)
	cfg := secureCfg()
	cfg.Storage.DefaultType = "local"
	cfg.Storage.GCS = config.GCSConfig{Anonymous: true, CredentialsJSON: "not json"}

	log, logs := observedLogger()
	require.NoError(t, checkStartupSecurity(cfg, log))
	assert.Zero(t, logs.FilterMessageSnippet("storage.gcs").Len())
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}
