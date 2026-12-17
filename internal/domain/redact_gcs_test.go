package domain

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// A gcs store's service account key is a credential like secret_key: no
// reader ever gets it back, only the credentials_json_set marker.
func TestRedactedBlobStore_GCS_CredentialsJSONSetMarker(t *testing.T) {
	t.Parallel()
	const key = `{"type":"service_account","private_key_id":"T50-SECRET-MARK","client_email":"sa@p.iam.gserviceaccount.com"}`
	bs := BlobStore{Name: "gcs", Type: "gcs", Config: map[string]any{
		"bucket": "t50-blobs", "endpoint": "", "credentials_json": key,
		// A marker a client echoed back must not survive as stored data.
		"credentials_json_set": false,
	}}

	got := RedactedBlobStore(bs)

	require.NotContains(t, got.Config, "credentials_json")
	require.Equal(t, true, got.Config["credentials_json_set"])
	require.Equal(t, map[string]any{"bucket": "t50-blobs", "endpoint": "", "credentials_json_set": true}, got.Config)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "T50-SECRET-MARK")
	require.NotContains(t, string(raw), "client_email")
	require.Equal(t, key, bs.Config["credentials_json"], "input must stay intact")

	bs.Config["credentials_json"] = ""
	got = RedactedBlobStore(bs)
	require.NotContains(t, got.Config, "credentials_json_set", "an empty credential is not a stored one")
}

// A credential stored as something other than a string (a legacy row, a
// restored backup) is still never served, and does not claim to be set.
func TestRedactedBlobStore_GCS_NonStringNoLeak(t *testing.T) {
	t.Parallel()
	for _, v := range []any{
		map[string]any{"private_key_id": "T50-SECRET-MARK"},
		[]any{"T50-SECRET-MARK"},
		float64(42),
		true,
		nil,
	} {
		got := RedactedBlobStore(BlobStore{Type: "gcs", Config: map[string]any{"bucket": "b", "credentials_json": v}})
		require.Equal(t, map[string]any{"bucket": "b"}, got.Config)
		raw, err := json.Marshal(got)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "T50-SECRET-MARK")
	}
}
