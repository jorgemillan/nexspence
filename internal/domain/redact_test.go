package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactedRepository_StripsProxyPassword(t *testing.T) {
	t.Parallel()
	r := Repository{
		Name: "maven-proxy",
		ProxyConfig: map[string]any{
			"remote_url":     "https://repo1.maven.org/maven2/",
			"proxy_username": "svc",
			"proxy_password": "s3cret",
		},
	}

	got := RedactedRepository(r)

	_, hasPassword := got.ProxyConfig["proxy_password"]
	require.False(t, hasPassword, "proxy_password must not be exposed")
	require.Equal(t, true, got.ProxyConfig[ProxyPasswordSetKey])
	require.Equal(t, "https://repo1.maven.org/maven2/", got.ProxyConfig["remote_url"])
	require.Equal(t, "svc", got.ProxyConfig["proxy_username"])
}

func TestRedactedRepository_DoesNotMutateInput(t *testing.T) {
	t.Parallel()
	r := Repository{
		ProxyConfig: map[string]any{"proxy_password": "s3cret"},
	}

	_ = RedactedRepository(r)

	require.Equal(t, "s3cret", r.ProxyConfig["proxy_password"], "input must stay intact")
	require.NotContains(t, r.ProxyConfig, ProxyPasswordSetKey)
}

func TestRedactedRepository_NoPasswordLeavesFlagUnset(t *testing.T) {
	t.Parallel()
	r := Repository{
		ProxyConfig: map[string]any{"remote_url": "https://example.test/"},
	}

	got := RedactedRepository(r)

	require.NotContains(t, got.ProxyConfig, ProxyPasswordSetKey)
	require.Equal(t, "https://example.test/", got.ProxyConfig["remote_url"])
}

func TestRedactedRepository_EmptyPasswordLeavesFlagUnset(t *testing.T) {
	t.Parallel()
	r := Repository{
		ProxyConfig: map[string]any{"proxy_password": ""},
	}

	got := RedactedRepository(r)

	require.NotContains(t, got.ProxyConfig, "proxy_password")
	require.NotContains(t, got.ProxyConfig, ProxyPasswordSetKey)
}

func TestRedactedRepository_NilProxyConfig(t *testing.T) {
	t.Parallel()
	r := Repository{Name: "hosted"}

	got := RedactedRepository(r)

	require.Nil(t, got.ProxyConfig)
	require.Equal(t, "hosted", got.Name)
}

func TestRedactedRepositories_RedactsEveryEntry(t *testing.T) {
	t.Parallel()
	list := []Repository{
		{Name: "a", ProxyConfig: map[string]any{"proxy_password": "one"}},
		{Name: "b"},
		{Name: "c", ProxyConfig: map[string]any{"proxy_password": "three"}},
	}

	got := RedactedRepositories(list)

	require.Len(t, got, 3)
	require.NotContains(t, got[0].ProxyConfig, "proxy_password")
	require.NotContains(t, got[2].ProxyConfig, "proxy_password")
	require.Equal(t, "one", list[0].ProxyConfig["proxy_password"], "input must stay intact")
}

func TestRedactedRepositories_Nil(t *testing.T) {
	t.Parallel()
	require.Nil(t, RedactedRepositories(nil))
}

func TestRedactedBlobStore_StripsSecretKey(t *testing.T) {
	t.Parallel()
	bs := BlobStore{
		Name: "archive", Type: "s3",
		Config: map[string]any{
			"bucket":     "artifacts",
			"region":     "eu-central-1",
			"access_key": "AKIAEXAMPLE",
			"secret_key": "sup3rs3cret",
		},
	}

	got := RedactedBlobStore(bs)

	require.NotContains(t, got.Config, "secret_key")
	require.Equal(t, true, got.Config[SecretKeySetKey])
	require.Equal(t, "artifacts", got.Config["bucket"])
	require.Equal(t, "AKIAEXAMPLE", got.Config["access_key"], "the key id is not a secret and stays visible")
}

func TestRedactedBlobStore_DoesNotMutateInput(t *testing.T) {
	t.Parallel()
	bs := BlobStore{Config: map[string]any{"secret_key": "sup3rs3cret"}}

	_ = RedactedBlobStore(bs)

	require.Equal(t, "sup3rs3cret", bs.Config["secret_key"], "input must stay intact")
	require.NotContains(t, bs.Config, SecretKeySetKey)
}

func TestRedactedBlobStore_EmptySecretLeavesFlagUnset(t *testing.T) {
	t.Parallel()
	bs := BlobStore{Config: map[string]any{"secret_key": "", "bucket": "artifacts"}}

	got := RedactedBlobStore(bs)

	require.NotContains(t, got.Config, "secret_key")
	require.NotContains(t, got.Config, SecretKeySetKey)
	require.Equal(t, "artifacts", got.Config["bucket"])
}

func TestRedactedBlobStore_NilConfig(t *testing.T) {
	t.Parallel()
	bs := BlobStore{Name: "local"}

	got := RedactedBlobStore(bs)

	require.Nil(t, got.Config)
	require.Equal(t, "local", got.Name)
}

func TestRedactedBlobStores_RedactsEveryEntry(t *testing.T) {
	t.Parallel()
	list := []BlobStore{
		{Name: "a", Config: map[string]any{"secret_key": "one"}},
		{Name: "b"},
		{Name: "c", Config: map[string]any{"secret_key": "three"}},
	}

	got := RedactedBlobStores(list)

	require.Len(t, got, 3)
	require.NotContains(t, got[0].Config, "secret_key")
	require.NotContains(t, got[2].Config, "secret_key")
	require.Equal(t, "one", list[0].Config["secret_key"], "input must stay intact")
}

func TestRedactedBlobStores_Nil(t *testing.T) {
	t.Parallel()
	require.Nil(t, RedactedBlobStores(nil))
}

// remote_password (upstream Basic auth, #281) is redacted like proxy_password.
func TestRedactedRepository_StripsRemotePassword(t *testing.T) {
	r := Repository{ProxyConfig: map[string]any{
		"remote_url":      "https://api.mapbox.com/",
		"remote_username": "deploy",
		"remote_password": "upstream-s3cret",
	}}
	got := RedactedRepository(r)
	if _, ok := got.ProxyConfig[RemotePasswordKey]; ok {
		t.Fatal("remote_password must be stripped")
	}
	if got.ProxyConfig[RemotePasswordSetKey] != true {
		t.Fatal("remote_password_set marker expected")
	}
	if got.ProxyConfig["remote_username"] != "deploy" {
		t.Fatal("remote_username must survive")
	}
}

func TestRedactedBlobStore_StripsAzureCredentials(t *testing.T) {
	bs := BlobStore{Config: map[string]any{
		"container":         "nx",
		"account_name":      "acct",
		"account_key":       "supersecret",
		"connection_string": "AccountKey=***",
		"sas_token":         "sig=abc",
	}}
	got := RedactedBlobStore(bs)
	for _, k := range []string{"account_key", "connection_string", "sas_token"} {
		if _, leaked := got.Config[k]; leaked {
			t.Errorf("%s leaked into the redacted config", k)
		}
		if got.Config[k+"_set"] != true {
			t.Errorf("%s_set marker missing", k)
		}
	}
	if got.Config["container"] != "nx" || got.Config["account_name"] != "acct" {
		t.Error("non-secret fields must survive redaction")
	}
}

func TestRemoteAuthMode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		pc       map[string]any
		wantMode string
		wantOK   bool
	}{
		{"nil proxyConfig", nil, "", true},
		{"absent", map[string]any{"remote_url": "https://x.pkg.dev"}, "", true},
		{"empty string", map[string]any{RemoteAuthKey: ""}, "", true},
		{"gcp", map[string]any{RemoteAuthKey: "gcp"}, RemoteAuthGCP, true},
		{"upper case", map[string]any{RemoteAuthKey: "GCP"}, "", false},
		{"padded", map[string]any{RemoteAuthKey: " gcp "}, "", false},
		{"aws", map[string]any{RemoteAuthKey: "aws"}, "", false},
		{"azure", map[string]any{RemoteAuthKey: "azure"}, "", false},
		{"basic", map[string]any{RemoteAuthKey: "basic"}, "", false},
		{"foo", map[string]any{RemoteAuthKey: "foo"}, "", false},
		{"null", map[string]any{RemoteAuthKey: nil}, "", false},
		{"false", map[string]any{RemoteAuthKey: false}, "", false},
		{"json number", map[string]any{RemoteAuthKey: float64(1)}, "", false},
		{"int", map[string]any{RemoteAuthKey: 1}, "", false},
		{"object", map[string]any{RemoteAuthKey: map[string]any{}}, "", false},
		{"list", map[string]any{RemoteAuthKey: []any{"gcp"}}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mode, ok := RemoteAuthMode(tt.pc)
			require.Equal(t, tt.wantMode, mode)
			require.Equal(t, tt.wantOK, ok)
		})
	}
}

func TestRedactedRepository_KeepsRemoteAuth(t *testing.T) {
	t.Parallel()
	r := Repository{
		Name: "gar-proxy",
		ProxyConfig: map[string]any{
			"remote_url":     "https://europe-west1-docker.pkg.dev/p/r",
			RemoteAuthKey:    RemoteAuthGCP,
			"proxy_password": "s3cret",
		},
	}

	got := RedactedRepository(r)

	require.Equal(t, RemoteAuthGCP, got.ProxyConfig[RemoteAuthKey], "remote_auth is not a secret")
	require.NotContains(t, got.ProxyConfig, RemoteAuthKey+"_set")
	require.NotContains(t, got.ProxyConfig, RemotePasswordSetKey)
	require.Equal(t, true, got.ProxyConfig[ProxyPasswordSetKey])
	require.Len(t, got.ProxyConfig, 3)
}
