package storage_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/storage"
)

func gcsDesc(id string, cfg map[string]any) storage.BlobStoreDescriptor {
	return storage.BlobStoreDescriptor{ID: id, Type: "gcs", Config: cfg}
}

// CA16: two logical stores that address the same bucket of the same service
// share one physical identity, so the GC of one never deletes what the other
// still references. Every Google host serves the same global bucket
// namespace; an emulator is a namespace of its own.
func TestPhysicalStoreIdentity_GCS_Table(t *testing.T) {
	google := storage.PhysicalStoreIdentity(gcsDesc("a", map[string]any{"bucket": "t50-blobs"}))
	require.Equal(t, "gcs|googleapis.com|t50-blobs", google)

	same := []storage.BlobStoreDescriptor{
		gcsDesc("b", map[string]any{"bucket": "t50-blobs", "endpoint": ""}),
		gcsDesc("c", map[string]any{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com"}),
		gcsDesc("d", map[string]any{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com:443"}),
		gcsDesc("e", map[string]any{"bucket": "t50-blobs", "endpoint": "https://STORAGE.GoogleAPIs.com/"}),
		gcsDesc("f", map[string]any{"bucket": "t50-blobs", "endpoint": "https://t50-gcs.googleapis.com"}),
		gcsDesc("g", map[string]any{"bucket": "t50-blobs", "credentials_json": `{"private_key_id":"` + gcsMarker + `"}`}),
		gcsDesc("h", map[string]any{"bucket": "t50-blobs", "credentials_json": `{"private_key_id":"other"}`}),
		gcsDesc("default", map[string]any{"bucket": "t50-blobs"}),
		gcsDesc("docker", map[string]any{"bucket": "t50-blobs"}),
		{ID: "s3-interop", Type: "s3", Config: map[string]any{"bucket": "t50-blobs", "region": "auto", "endpoint": "https://storage.googleapis.com",
			"access_key": "GOOG1", "secret_key": gcsMarker}},
		{ID: "s3-interop-2", Type: "s3", Config: map[string]any{"bucket": "t50-blobs", "region": "us", "endpoint": "https://Storage.GoogleAPIs.com:443/"}},
	}
	for _, desc := range same {
		got := storage.PhysicalStoreIdentity(desc)
		assert.Equal(t, google, got, "%s %v", desc.Type, desc.Config["endpoint"])
		assert.NotContains(t, got, gcsMarker)
	}

	emulator := storage.PhysicalStoreIdentity(gcsDesc("emu", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443"}))
	assert.Equal(t, "gcs|http://fake:4443|t50-blobs", emulator)
	assert.Equal(t, emulator, storage.PhysicalStoreIdentity(gcsDesc("emu2", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "HTTP://FAKE:4443/"})))
	assert.Equal(t, emulator, storage.PhysicalStoreIdentity(gcsDesc("emu3", map[string]any{"bucket": "t50-blobs", "endpoint": "http://fake:4443"})),
		"anonymous is not part of the identity")

	different := []storage.BlobStoreDescriptor{
		gcsDesc("x1", map[string]any{"bucket": "t50-other"}),
		gcsDesc("x2", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4444"}),
		gcsDesc("x3", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake2:4443"}),
		gcsDesc("x4", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "https://fake:4443"}),
		{ID: "s3-other-bucket", Type: "s3", Config: map[string]any{"bucket": "t50-other", "endpoint": "https://storage.googleapis.com"}},
		{ID: "s3-other-host", Type: "s3", Config: map[string]any{"bucket": "t50-blobs", "endpoint": "http://minio:9000"}},
	}
	for _, desc := range different {
		got := storage.PhysicalStoreIdentity(desc)
		assert.NotEqual(t, google, got, "%s %v", desc.ID, desc.Config)
		assert.NotEqual(t, emulator, got, "%s %v", desc.ID, desc.Config)
	}
	assert.Equal(t, "gcs|googleapis.com|t50-other", storage.PhysicalStoreIdentity(different[4]))
}
