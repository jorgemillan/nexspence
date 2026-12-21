package service_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
)

// Spec 50, I6: blob_stores.json in a backup keeps the stored config as it
// is, credentials and keys outside the gcs closed list included — the
// response redaction (domain.RedactedBlobStore) never reaches the export.
func TestBackup_Export_BlobStoresJSONNotRedacted(t *testing.T) {
	ctx := context.Background()
	svc := buildBackupSvc()
	cfgs := map[string]map[string]any{
		"gcs": {"bucket": "t50-blobs", "endpoint": "", "credentials_json": `{"type":"service_account"}`, "private_key": "loose"},
		"s3":  {"bucket": "b", "region": "eu", "access_key": "a", "secret_key": "s"},
	}
	for typ, cfg := range cfgs {
		require.NoError(t, svc.BlobStores.Create(ctx, &domain.BlobStore{Name: "t50-" + typ, Type: typ, Config: cfg}))
	}

	var buf bytes.Buffer
	require.NoError(t, svc.Export(ctx, &buf))
	gr, err := gzip.NewReader(&buf)
	require.NoError(t, err)
	tr := tar.NewReader(gr)
	var stores []domain.BlobStore
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if hdr.Name == "blob_stores.json" {
			require.NoError(t, json.NewDecoder(tr).Decode(&stores))
		}
	}
	got := map[string]map[string]any{}
	for _, bs := range stores {
		if _, ok := cfgs[bs.Type]; ok && bs.Name == "t50-"+bs.Type {
			got[bs.Type] = bs.Config
		}
	}
	require.Equal(t, cfgs, got)
}
