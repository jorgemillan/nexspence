package service_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

const gcsSiblingStoreID = "00000000-0000-0000-0000-000000000050"

// sharedBucketGC sets up one physical bucket (shared) behind two logical
// stores, with a blob referenced only through sibling.
func sharedBucketGC(t *testing.T, compacted, sibling *domain.BlobStore) (*service.BlobGCService, *testutil.BlobStore) {
	t.Helper()
	ctx := context.Background()
	assets := testutil.NewAssetRepo()
	shared := testutil.NewBlobStore()
	require.NoError(t, shared.Put(ctx, "sibling-live", bytes.NewReader([]byte("live")), 4))
	require.NoError(t, shared.Put(ctx, "orphan", bytes.NewReader([]byte("old")), 3))
	require.NoError(t, assets.Create(ctx, &domain.Asset{
		ComponentID: "c1", RepositoryID: "r1", Repository: "repo",
		Path: "/f", BlobKey: "sibling-live", BlobStoreID: sibling.ID, SizeBytes: 4,
	}))
	stores := testutil.NewBlobStoreRepo(compacted, sibling).WithAssets(assets)
	return &service.BlobGCService{Assets: assets, Stores: stores, Resolver: testutil.NewFakeResolver(shared)}, shared
}

// CA17: two logical gcs stores over one bucket (different credentials and
// endpoint spellings): the GC of one keeps what the other references.
func TestGC_SharedGCSBucket_ProtectsOtherLogicalStore(t *testing.T) {
	gc, shared := sharedBucketGC(t,
		&domain.BlobStore{ID: defaultStoreID, Name: "t50-gcs-b", Type: "gcs", UsedBytes: 3,
			Config: map[string]any{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com:443", "credentials_json": "{}"}},
		&domain.BlobStore{ID: gcsSiblingStoreID, Name: "t50-gcs-a", Type: "gcs", UsedBytes: 4,
			Config: map[string]any{"bucket": "t50-blobs"}},
	)
	result, err := gc.CompactStore(context.Background(), "t50-gcs-b", service.GCOptions{})
	require.NoError(t, err)
	assert.Equal(t, 1, result.Orphans)
	assert.False(t, shared.Has("orphan"))
	assert.True(t, shared.Has("sibling-live"), "a reference in the sibling gcs store protects the shared-bucket blob")
}

// CA17, C11: an s3 store on the GCS interoperability endpoint and a gcs store
// over the same bucket are one namespace to the GC, in both directions.
func TestGC_S3InteropAndGCS_ProtectReferenced(t *testing.T) {
	s3 := func(id, name string) *domain.BlobStore {
		return &domain.BlobStore{ID: id, Name: name, Type: "s3",
			Config: map[string]any{"bucket": "t50-blobs", "region": "auto", "endpoint": "https://storage.googleapis.com", "secret_key": "x"}}
	}
	gcs := func(id, name string) *domain.BlobStore {
		return &domain.BlobStore{ID: id, Name: name, Type: "gcs", Config: map[string]any{"bucket": "t50-blobs"}}
	}
	for _, tc := range []struct {
		name               string
		compacted, sibling *domain.BlobStore
	}{
		{"compact s3, referenced by gcs", s3(defaultStoreID, "t50-s3"), gcs(gcsSiblingStoreID, "t50-gcs")},
		{"compact gcs, referenced by s3", gcs(defaultStoreID, "t50-gcs"), s3(gcsSiblingStoreID, "t50-s3")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gc, shared := sharedBucketGC(t, tc.compacted, tc.sibling)
			_, err := gc.CompactStore(context.Background(), tc.compacted.Name, service.GCOptions{})
			require.NoError(t, err)
			assert.False(t, shared.Has("orphan"))
			assert.True(t, shared.Has("sibling-live"))
		})
	}
}

// refusingDelete is a store whose deletes fail, as GCS refuses to delete an
// object under a retention policy or a hold.
type refusingDelete struct{ *testutil.BlobStore }

func (refusingDelete) Delete(context.Context, string) error {
	return errors.New("gcs: access denied")
}

// CA26: a delete the bucket refuses is reported in the result and does not
// take its bytes off used_bytes (existing GC behavior, unchanged for gcs).
func TestGC_GCSDeleteRefused_CountedNotSubtracted(t *testing.T) {
	ctx := context.Background()
	inner := testutil.NewBlobStore()
	require.NoError(t, inner.Put(ctx, "held", bytes.NewReader([]byte("held!")), 5))
	stores := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: defaultStoreID, Name: "t50-gcs", Type: "gcs", UsedBytes: 5,
		Config: map[string]any{"bucket": "t50-blobs"}})
	gc := &service.BlobGCService{Assets: testutil.NewAssetRepo(), Stores: stores,
		Resolver: testutil.NewFakeResolver(refusingDelete{inner})}

	result, err := gc.CompactStore(ctx, "t50-gcs", service.GCOptions{})
	require.NoError(t, err)
	require.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0], "delete held")
	assert.True(t, inner.Has("held"))
	got, err := stores.Get(ctx, "t50-gcs")
	require.NoError(t, err)
	assert.Equal(t, int64(5), got.UsedBytes, "used_bytes does not drop for a blob still in the bucket")
}
