package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// minimalConfigFile writes the settings Load insists on and returns its path.
func minimalConfigFile(t *testing.T, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "" +
		"database:\n  dsn: \"postgres://u:p@localhost:5432/db?sslmode=disable\"\n" +
		"auth:\n  jwt_secret: \"a-unique-production-secret-at-least-32b\"\n" + extra
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// Spec 50, R19: every storage.gcs.* key has a default, and none of them
// changes how a server that does not use gcs starts.
func TestLoad_StorageGCS_Defaults(t *testing.T) {
	cfg, err := Load(minimalConfigFile(t, ""))
	require.NoError(t, err)
	assert.Equal(t, "local", cfg.Storage.DefaultType)
	assert.Equal(t, GCSConfig{}, cfg.Storage.GCS)
}

// Spec 50, R19 and CA28: the whole gcs section reaches the config from the
// environment, the boolean included (env_reach_test.go only walks strings
// and ints).
func TestLoad_StorageGCS_FromEnv(t *testing.T) {
	t.Setenv("NEXSPENCE_STORAGE_DEFAULT_TYPE", "gcs")
	t.Setenv("NEXSPENCE_STORAGE_GCS_BUCKET", "t50-blobs")
	t.Setenv("NEXSPENCE_STORAGE_GCS_ENDPOINT", "http://fake-gcs:4443")
	t.Setenv("NEXSPENCE_STORAGE_GCS_CREDENTIALS_JSON", `{"type":"service_account"}`)
	t.Setenv("NEXSPENCE_STORAGE_GCS_ANONYMOUS", "true")

	cfg, err := Load(minimalConfigFile(t, ""))
	require.NoError(t, err)
	assert.Equal(t, "gcs", cfg.Storage.DefaultType)
	assert.Equal(t, GCSConfig{
		Bucket:          "t50-blobs",
		Endpoint:        "http://fake-gcs:4443",
		CredentialsJSON: `{"type":"service_account"}`,
		Anonymous:       true,
	}, cfg.Storage.GCS)
}

// The same keys from the config file.
func TestLoad_StorageGCS_FromFile(t *testing.T) {
	cfg, err := Load(minimalConfigFile(t, ""+
		"storage:\n  default_type: gcs\n  gcs:\n"+
		"    bucket: t50-blobs\n    endpoint: https://storage.googleapis.com\n    anonymous: false\n"))
	require.NoError(t, err)
	assert.Equal(t, "gcs", cfg.Storage.DefaultType)
	assert.Equal(t, "t50-blobs", cfg.Storage.GCS.Bucket)
	assert.Equal(t, "https://storage.googleapis.com", cfg.Storage.GCS.Endpoint)
	assert.False(t, cfg.Storage.GCS.Anonymous)
	assert.Empty(t, cfg.UnknownKeys, "storage.gcs.* are known keys")
}

// Spec 50, R19: default_type=gcs is accepted; ValidateStorage does not look
// at storage.gcs.* (that check needs the outbound policy and runs at
// startup), so an empty bucket is not its business. Its message names gcs.
func TestValidateStorage_AcceptsGCS(t *testing.T) {
	require.NoError(t, ValidateStorage(StorageConfig{DefaultType: "gcs"}))
	err := ValidateStorage(StorageConfig{DefaultType: "GCS"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"gcs"`)
}
