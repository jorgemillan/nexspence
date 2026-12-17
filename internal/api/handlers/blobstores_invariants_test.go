package handlers_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
)

// TestBlobStore_ExistingTypes_ResponsesUnchanged pins what the blob store API
// answers for the types that existed before gcs: the status codes, the
// redacted config every reader sees, and the error an unknown type still gets
// (no closed list of types is introduced). Adding a new type must leave every
// one of these answers as it is.
func TestBlobStore_ExistingTypes_ResponsesUnchanged(t *testing.T) {
	member := &domain.BlobStore{ID: "m1", Name: "member", Type: "local", Config: map[string]any{"path": t.TempDir()}}
	localPath := t.TempDir()
	cases := []struct {
		typ        string
		create     map[string]any
		wantConfig map[string]any
	}{
		{
			typ: "s3",
			create: map[string]any{"bucket": "artifacts", "region": "us-east-1", "endpoint": "http://minio:9000",
				"access_key": "AKIAEXAMPLE", "secret_key": "s3-secret-value", "force_path_style": true},
			wantConfig: map[string]any{"bucket": "artifacts", "region": "us-east-1", "endpoint": "http://minio:9000",
				"access_key": "AKIAEXAMPLE", domain.SecretKeySetKey: true, "force_path_style": true},
		},
		{
			typ: "azure",
			create: map[string]any{"container": "nx", "account_name": "acct", "account_key": "azure-secret-value",
				"endpoint": "http://azurite:10000/devstoreaccount1"},
			wantConfig: map[string]any{"container": "nx", "account_name": "acct", "account_key_set": true,
				"endpoint": "http://azurite:10000/devstoreaccount1"},
		},
		{
			typ:        "local",
			create:     map[string]any{"path": localPath},
			wantConfig: map[string]any{"path": localPath},
		},
		{
			typ:        "group",
			create:     map[string]any{"fill_policy": "round_robin", "member_ids": []any{"m1"}},
			wantConfig: map[string]any{"fill_policy": "round_robin", "member_ids": []any{"m1"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.typ, func(t *testing.T) {
			r, repo, _, _, _ := mountBlobStores(t, member)
			name := "inv-" + tc.typ

			rec := do(t, r, http.MethodPost, "/service/rest/v1/blobstores/"+tc.typ,
				map[string]any{"name": name, "config": tc.create})
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			assertBlobStoreBody(t, rec.Body.Bytes(), name, tc.typ, tc.wantConfig)

			rec = do(t, r, http.MethodGet, "/service/rest/v1/blobstores/"+name, nil)
			require.Equal(t, http.StatusOK, rec.Code)
			assertBlobStoreBody(t, rec.Body.Bytes(), name, tc.typ, tc.wantConfig)

			rec = do(t, r, http.MethodGet, "/service/rest/v1/blobstores", nil)
			require.Equal(t, http.StatusOK, rec.Code)
			var list []map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
			found := false
			for _, item := range list {
				if item["name"] == name {
					found = true
					assert.Equal(t, tc.wantConfig, item["config"])
				}
			}
			assert.True(t, found, "the created store is listed")

			rec = do(t, r, http.MethodPost, "/api/v1/blobstores/recompute-usage", nil)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.NotContains(t, rec.Body.String(), "secret-value")

			// A quota-only edit keeps the stored config, credential included.
			quota := int64(1 << 30)
			rec = do(t, r, http.MethodPut, "/service/rest/v1/blobstores/"+tc.typ+"/"+name, map[string]any{"quotaBytes": quota})
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assertBlobStoreBody(t, rec.Body.Bytes(), name, tc.typ, tc.wantConfig)
			stored, err := repo.Get(testContext(), name)
			require.NoError(t, err)
			require.NotNil(t, stored.QuotaBytes)
			assert.Equal(t, quota, *stored.QuotaBytes)

			// The row's type wins over the URL's: an edit through another
			// type's route is still stored with the row's type.
			rec = do(t, r, http.MethodPut, "/service/rest/v1/blobstores/local/"+name, map[string]any{"config": tc.create})
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assertBlobStoreBody(t, rec.Body.Bytes(), name, tc.typ, tc.wantConfig)

			rec = do(t, r, http.MethodDelete, "/service/rest/v1/blobstores/"+name, nil)
			require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
			_, err = repo.Get(testContext(), name)
			require.Error(t, err)
		})
	}

	t.Run("unknown type still reaches the database", func(t *testing.T) {
		r, repo, _, _, _ := mountBlobStores(t)
		// What postgres answers when the CHECK on blob_stores.type refuses
		// the row; the handler does not keep a list of types of its own.
		repo.Err = errors.New(`ERROR: new row for relation "blob_stores" violates check constraint "blob_stores_type_check" (SQLSTATE 23514)`)
		rec := do(t, r, http.MethodPost, "/service/rest/v1/blobstores/foo",
			map[string]any{"name": "inv-foo", "config": map[string]any{"bucket": "b"}})
		require.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "blob_stores_type_check")
	})

	t.Run("test connection answers per type", func(t *testing.T) {
		r, _, _, _, _ := mountBlobStores(t)
		for _, tc := range []struct {
			body      map[string]any
			wantOK    bool
			wantError string
		}{
			{map[string]any{"type": "local", "config": map[string]any{"path": t.TempDir()}}, true, ""},
			{map[string]any{"type": "s3", "config": map[string]any{"region": "us-east-1"}}, false, "s3 blob store: bucket is required"},
			{map[string]any{"type": "azure", "config": map[string]any{"account_name": "acct"}}, false, "azure blob store: container is required"},
			{map[string]any{"type": "foo", "config": map[string]any{}}, false, `unknown blob store type "foo"`},
		} {
			rec := do(t, r, http.MethodPost, "/api/v1/blobstores/test", tc.body)
			require.Equal(t, http.StatusOK, rec.Code)
			var resp map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.Equal(t, tc.wantOK, resp["ok"], tc.body["type"])
			if tc.wantError != "" {
				assert.Equal(t, tc.wantError, resp["error"], tc.body["type"])
			} else {
				assert.NotContains(t, resp, "error")
			}
		}
	})

	t.Run("compact dry run and usage", func(t *testing.T) {
		quota := int64(2048)
		r, _, _, _, _ := mountBlobStores(t, &domain.BlobStore{ID: "bs-s3", Name: "inv-s3", Type: "s3",
			QuotaBytes: &quota, UsedBytes: 10,
			Config: map[string]any{"bucket": "b", "secret_key": "s3-secret-value"}})
		rec := do(t, r, http.MethodPost, "/api/v1/blobstores/inv-s3/compact?dry_run=true", nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var gc map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &gc))
		assert.Equal(t, true, gc["dryRun"])

		rec = do(t, r, http.MethodGet, "/api/v1/blob-stores/inv-s3/usage", nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "s3-secret-value")
		assert.Contains(t, rec.Body.String(), domain.SecretKeySetKey)
	})
}

func assertBlobStoreBody(t *testing.T, body []byte, name, typ string, wantConfig map[string]any) {
	t.Helper()
	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, name, got["name"])
	assert.Equal(t, typ, got["type"])
	assert.Equal(t, wantConfig, got["config"])
	assert.NotContains(t, string(body), "secret-value")
}
