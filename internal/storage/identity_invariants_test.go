package storage_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nexspence-oss/nexspence/internal/storage"
)

// The physical identity of every store type that existed before gcs is part
// of what GC relies on to decide whether a blob is still referenced: a change
// in any of these strings lets the GC of one logical store delete what another
// one still references. The table pins the exact strings. The only planned
// exception is an s3 store whose endpoint is the GCS interoperability host
// itself (https://storage.googleapis.com), which shares the gcs identity of
// the same bucket; every neighbor of that host is pinned here as plain s3.
func TestPhysicalStoreIdentity_ExistingTypesUnchanged(t *testing.T) {
	cases := []struct {
		name string
		desc storage.BlobStoreDescriptor
		want string
	}{
		{"local with path", storage.BlobStoreDescriptor{ID: "l1", Type: "local", Config: map[string]any{"path": "/data/blobs-a"}}, "local|/data/blobs-a"},
		{"local default path", storage.BlobStoreDescriptor{ID: "l2", Type: "local"}, "local|" + storage.DefaultLocalBasePath},
		{"empty type is local", storage.BlobStoreDescriptor{ID: "l3", Config: map[string]any{"path": "/srv/x"}}, "local|/srv/x"},
		{"s3 aws", storage.BlobStoreDescriptor{ID: "s1", Type: "s3", Config: map[string]any{"bucket": "b", "region": "us-east-1"}}, "s3||us-east-1|b"},
		{"s3 minio normalized", storage.BlobStoreDescriptor{ID: "s2", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "us-east-1", "endpoint": "http://MinIO:9000/", "access_key": "AK", "secret_key": "SK",
		}}, "s3|http://minio:9000|us-east-1|b"},
		{"s3 aws endpoint", storage.BlobStoreDescriptor{ID: "s3", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "eu-west-1", "endpoint": "https://s3.amazonaws.com",
		}}, "s3|https://s3.amazonaws.com|eu-west-1|b"},
		{"s3 google http scheme stays s3", storage.BlobStoreDescriptor{ID: "s4", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "auto", "endpoint": "http://storage.googleapis.com",
		}}, "s3|http://storage.googleapis.com|auto|b"},
		{"s3 google lookalike host stays s3", storage.BlobStoreDescriptor{ID: "s5", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "auto", "endpoint": "https://storage.googleapis.com.attacker.example",
		}}, "s3|https://storage.googleapis.com.attacker.example|auto|b"},
		{"s3 google virtual-hosted stays s3", storage.BlobStoreDescriptor{ID: "s6", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "auto", "endpoint": "https://b.storage.googleapis.com",
		}}, "s3|https://b.storage.googleapis.com|auto|b"},
		{"s3 google other port stays s3", storage.BlobStoreDescriptor{ID: "s7", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "auto", "endpoint": "https://storage.googleapis.com:8443",
		}}, "s3|https://storage.googleapis.com:8443|auto|b"},
		{"s3 google with path stays s3", storage.BlobStoreDescriptor{ID: "s8", Type: "s3", Config: map[string]any{
			"bucket": "b", "region": "auto", "endpoint": "https://storage.googleapis.com/x",
		}}, "s3|https://storage.googleapis.com/x|auto|b"},
		{"azure account", storage.BlobStoreDescriptor{ID: "a1", Type: "azure", Config: map[string]any{
			"container": "blobs", "account_name": "acct", "account_key": "YQ==",
		}}, "azure|https://acct.blob.core.windows.net/blobs"},
		{"azure endpoint", storage.BlobStoreDescriptor{ID: "a2", Type: "azure", Config: map[string]any{
			"container": "blobs", "endpoint": "http://Azurite:10000/devstoreaccount1/",
		}}, "azure|http://azurite:10000/devstoreaccount1/blobs"},
		{"group", storage.BlobStoreDescriptor{ID: "g1", Type: "group", Config: map[string]any{"member_ids": []any{"l1"}}}, "group|g1"},
		{"unknown type", storage.BlobStoreDescriptor{ID: "u1", Type: "foo", Config: map[string]any{"bucket": "b"}}, "foo|u1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, storage.PhysicalStoreIdentity(tc.desc))
		})
	}
}
