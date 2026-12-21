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

// A gcs row that reached the database without the handler (a restored backup,
// SQL) can carry keys outside the closed list of R2 (k), like a loose
// private_key. Readers still get only bucket, endpoint, anonymous and the
// credentials_json_set marker (R4).
func TestRedactedBlobStore_GCS_ClosedList(t *testing.T) {
	t.Parallel()
	const pem = "-----BEGIN PRIVATE KEY-----\nT50-SECRET-MARK\n-----END PRIVATE KEY-----\n"
	cases := []struct {
		name string
		cfg  map[string]any
		want map[string]any
	}{
		{
			name: "loose private key next to a json credential",
			cfg: map[string]any{
				"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com", "anonymous": false,
				"credentials_json": `{"type":"service_account"}`,
				"private_key":      pem, "private_key_id": "T50-SECRET-MARK", "client_email": "sa@p.iam.gserviceaccount.com",
			},
			want: map[string]any{
				"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com", "anonymous": false,
				"credentials_json_set": true,
			},
		},
		{
			name: "loose private key without credential",
			cfg:  map[string]any{"bucket": "b", "private_key": pem, "private_key_id": "T50-SECRET-MARK"},
			want: map[string]any{"bucket": "b"},
		},
		{
			name: "credentials_json as an object",
			cfg:  map[string]any{"bucket": "b", "credentials_json": map[string]any{"private_key": pem}},
			want: map[string]any{"bucket": "b"},
		},
		{
			name: "unknown key and keys of other store types",
			cfg: map[string]any{
				"bucket": "b", "anonymous": true, "endpoint": "http://gcs-fake:4443",
				"x-extra": "T50-SECRET-MARK", "secret_key": "T50-SECRET-MARK", "path": "/data",
				"credentials_json_set": false, "secret_key_set": true,
			},
			want: map[string]any{"bucket": "b", "anonymous": true, "endpoint": "http://gcs-fake:4443"},
		},
		{
			name: "listed keys with the wrong type are dropped",
			cfg: map[string]any{
				"bucket":    map[string]any{"private_key": "T50-SECRET-MARK"},
				"endpoint":  []any{"T50-SECRET-MARK"},
				"anonymous": "T50-SECRET-MARK",
			},
			want: map[string]any{},
		},
		{
			name: "endpoint with userinfo loses it",
			cfg:  map[string]any{"bucket": "b", "endpoint": "https://user:T50-SECRET-MARK@storage.googleapis.com"},
			want: map[string]any{"bucket": "b", "endpoint": "https://storage.googleapis.com"},
		},
		{
			name: "endpoint that does not parse is dropped",
			cfg:  map[string]any{"bucket": "b", "endpoint": "https://user:T50-SECRET-MARK@host:port%zz"},
			want: map[string]any{"bucket": "b"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bs := BlobStore{Name: "gcs", Type: "gcs", Config: tc.cfg}
			got := RedactedBlobStore(bs)
			require.Equal(t, tc.want, got.Config)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "T50-SECRET-MARK")
			require.NotContains(t, string(raw), "BEGIN PRIVATE KEY")
		})
	}
}

// The input map of a gcs store is left as it was, and a nil config stays nil.
func TestRedactedBlobStore_GCS_DoesNotMutateInput(t *testing.T) {
	t.Parallel()
	cfg := map[string]any{"bucket": "b", "private_key": "T50-SECRET-MARK", "credentials_json": "{}"}
	_ = RedactedBlobStore(BlobStore{Type: "gcs", Config: cfg})
	require.Equal(t, map[string]any{"bucket": "b", "private_key": "T50-SECRET-MARK", "credentials_json": "{}"}, cfg)
	require.Nil(t, RedactedBlobStore(BlobStore{Type: "gcs"}).Config)
}

// The closed list is only for gcs: the other types keep today's behavior of
// stripping the listed secrets and passing every other key through (I2).
func TestRedactedBlobStore_OtherTypesUnchanged(t *testing.T) {
	t.Parallel()
	for _, typ := range []string{"s3", "azure", "local", "group", "GCS", ""} {
		cfg := map[string]any{"bucket": "b", "region": "eu", "private_key": "loose", "secret_key": "s", "path": "/p", "members": []any{"a"}}
		got := RedactedBlobStore(BlobStore{Type: typ, Config: cfg})
		require.Equal(t, map[string]any{
			"bucket": "b", "region": "eu", "private_key": "loose", "secret_key_set": true, "path": "/p", "members": []any{"a"},
		}, got.Config, typ)
	}
}

// The endpoint is served only in the shape the gcs validator accepts: an
// absolute http or https URL (any case) with a host, an optional port and no
// path beyond "/", query or fragment. Userinfo is removed as before. Any
// other string, which can only arrive by restore or SQL, is dropped instead
// of served, since it may carry a secret that url.Parse does not see as
// userinfo (A-bis1 of T20 bis). An endpoint the API accepts is served
// exactly as stored.
func TestRedactedBlobStore_GCS_EndpointShape(t *testing.T) {
	t.Parallel()
	served := []string{
		"",
		"https://storage.googleapis.com",
		"https://storage.googleapis.com/",
		"https://storage.googleapis.com:443",
		"HTTPS://Storage.GoogleAPIs.com",
		"Https://storage.googleapis.com:8443/",
		"http://gcs-fake:4443",
		"http://127.0.0.1:4443",
		"https://[::1]:4443",
		"http://[fe80::1]",
	}
	for _, ep := range served {
		t.Run("served "+ep, func(t *testing.T) {
			t.Parallel()
			got := RedactedBlobStore(BlobStore{Type: "gcs", Config: map[string]any{"bucket": "b", "endpoint": ep}})
			require.Equal(t, map[string]any{"bucket": "b", "endpoint": ep}, got.Config)
		})
	}

	stripped := map[string]string{
		"https://user:T50-SECRET-MARK@storage.googleapis.com": "https://storage.googleapis.com",
		"https://T50-SECRET-MARK@storage.googleapis.com/":     "https://storage.googleapis.com/",
		"HTTP://u:T50-SECRET-MARK@gcs-fake:4443":              "http://gcs-fake:4443",
		"https://u:T50-SECRET-MARK@[::1]:4443":                "https://[::1]:4443",
	}
	for ep, want := range stripped {
		t.Run("userinfo "+want, func(t *testing.T) {
			t.Parallel()
			got := RedactedBlobStore(BlobStore{Type: "gcs", Config: map[string]any{"bucket": "b", "endpoint": ep}})
			require.Equal(t, map[string]any{"bucket": "b", "endpoint": want}, got.Config)
		})
	}

	dropped := []string{
		"u:T50-SECRET-MARK@t50-gcs-http",
		"t50-gcs-http:T50-SECRET-MARK",
		"//u:T50-SECRET-MARK@t50-gcs-http",
		"t50-gcs-http/T50-SECRET-MARK",
		"https:T50-SECRET-MARK@storage.googleapis.com",
		"mailto:T50-SECRET-MARK@storage.googleapis.com",
		"https://storage.googleapis.com/?key=T50-SECRET-MARK",
		"https://storage.googleapis.com?key=T50-SECRET-MARK",
		"https://u:T50-SECRET-MARK@storage.googleapis.com?key=T50-SECRET-MARK",
		"https://storage.googleapis.com?",
		"https://storage.googleapis.com#T50-SECRET-MARK",
		"https://storage.googleapis.com/#T50-SECRET-MARK",
		"https://storage.googleapis.com#",
		"https://storage.googleapis.com/T50-SECRET-MARK",
		"https://storage.googleapis.com/b/T50-SECRET-MARK/",
		"https://storage.googleapis.com/%2F",
		"ftp://storage.googleapis.com",
		"ftp://u:T50-SECRET-MARK@storage.googleapis.com",
		"gs://T50-SECRET-MARK",
		"file:///T50-SECRET-MARK",
		"https:///T50-SECRET-MARK",
		"https://",
		"https://:443",
		"https://u:T50-SECRET-MARK@",
	}
	for _, ep := range dropped {
		t.Run("dropped "+ep, func(t *testing.T) {
			t.Parallel()
			got := RedactedBlobStore(BlobStore{Type: "gcs", Config: map[string]any{"bucket": "b", "endpoint": ep, "anonymous": true}})
			require.Equal(t, map[string]any{"bucket": "b", "anonymous": true}, got.Config)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "T50-SECRET-MARK")
		})
	}
}
