package storage_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/storage"
)

const gcsMarker = "T50-SECRET-MARK"

var (
	testKeyOnce sync.Once
	testKeyPEM  string
)

// testPrivateKeyPEM returns an RSA key made for this test binary: a service
// account JSON needs one to look real, and no real key is ever used.
func testPrivateKeyPEM(t testing.TB) string {
	t.Helper()
	testKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		testKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	return testKeyPEM
}

// saJSON builds a service account key from raw `"key":value` members, in the
// order given, so a test can write duplicates, odd capitalization or any key
// order the decoder would otherwise normalize away.
func saJSON(members ...string) string {
	return "{" + strings.Join(members, ",") + "}"
}

// validSA is a well-formed service account key carrying the marker in the
// fields a leak would expose.
func validSA(t testing.TB, extra ...string) string {
	t.Helper()
	pk, _ := json.Marshal(testPrivateKeyPEM(t))
	members := []string{
		`"type":"service_account"`,
		`"project_id":"t50-project"`,
		`"private_key_id":"` + gcsMarker + `-kid"`,
		`"private_key":` + string(pk),
		`"client_email":"t50-sa@t50-project.iam.gserviceaccount.com"`,
		`"client_id":"1234567890"`,
		`"auth_uri":"https://accounts.google.com/o/oauth2/auth"`,
		`"token_uri":"https://oauth2.googleapis.com/token"`,
		`"universe_domain":"googleapis.com"`,
	}
	return saJSON(append(members, extra...)...)
}

// adcPolicy is a provider enabled for the operator's list plus the public
// GCS endpoint, the configuration a store in ADC mode needs.
func adcPolicy() cloudauth.Policy {
	return cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", "storage.googleapis.com"}}
}

// noNetwork fails the test if anything dials while it runs, and counts the
// connections a listener receives: the validator must never contact a URL
// the config names.
type noNetwork struct {
	listener *httptest.Server
	conns    atomic.Int64
	dials    atomic.Int64
}

func newNoNetwork(t *testing.T) *noNetwork {
	t.Helper()
	nn := &noNetwork{}
	nn.listener = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	nn.listener.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			nn.conns.Add(1)
		}
	}
	nn.listener.Start()
	t.Cleanup(nn.listener.Close)

	prev := http.DefaultTransport
	http.DefaultTransport = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		nn.dials.Add(1)
		return nil, errors.New("test: dial attempted")
	}}
	t.Cleanup(func() {
		http.DefaultTransport = prev
		require.Zero(t, nn.dials.Load(), "the validator dialed out")
		require.Zero(t, nn.conns.Load(), "the listener named in the config was contacted")
	})
	return nn
}

func (nn *noNetwork) url() string { return nn.listener.URL }

// requireConfigError checks err names key and repeats none of the secrets.
func requireConfigError(t *testing.T, err error, key string, secrets ...string) {
	t.Helper()
	require.Error(t, err)
	var ce *storage.GCSConfigError
	require.True(t, errors.As(err, &ce), "error %v is not a GCSConfigError", err)
	assert.Equal(t, key, ce.Key)
	assert.Contains(t, err.Error(), key, "the message names the key")
	for _, s := range append(secrets, gcsMarker) {
		assert.NotContains(t, err.Error(), s)
	}
}

// CA3, CA5: bucket names, the closed list of keys and their types, the size
// cap and the anonymous mode.
func TestValidateGCSConfig_Table(t *testing.T) {
	newNoNetwork(t)
	sa := validSA(t)
	oversized := `{"type":"service_account","private_key_id":"` + gcsMarker + `","pad":"` + strings.Repeat("x", 64*1024) + `"}`
	require.Greater(t, len(oversized), 64*1024)

	valid := []map[string]any{
		{"bucket": "t50-blobs"},
		{"bucket": "a_b-c"},
		{"bucket": "a.b.c"},
		{"bucket": "abc"},
		{"bucket": strings.Repeat("a", 63)},
		{"bucket": strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 30)},
		{"bucket": "t50-blobs", "endpoint": ""},
		{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com"},
		{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com:443"},
		{"bucket": "t50-blobs", "endpoint": "https://STORAGE.googleapis.com/"},
		{"bucket": "t50-blobs", "credentials_json": ""},
		{"bucket": "t50-blobs", "credentials_json": sa},
		{"bucket": "t50-blobs", "credentials_json": sa, "endpoint": "https://t50-gcs.googleapis.com"},
		{"bucket": "t50-blobs", "credentials_json": sa, "credentials_json_set": true},
		{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443"},
		{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443/"},
		{"bucket": "t50-blobs", "anonymous": true, "endpoint": "https://10.0.0.1"},
		{"bucket": "t50-blobs", "anonymous": false},
	}
	for _, cfg := range valid {
		assert.NoError(t, storage.ValidateGCSConfig(cfg, adcPolicy(), storage.GCSValidateOptions{}), "%v", cfg)
	}
	assert.Equal(t, 222, len(valid[5]["bucket"].(string)))

	invalid := []struct {
		name string
		cfg  map[string]any
		key  string
	}{
		{"no bucket", map[string]any{}, "bucket"},
		{"empty bucket", map[string]any{"bucket": ""}, "bucket"},
		{"bucket too short", map[string]any{"bucket": "ab"}, "bucket"},
		{"bucket too long", map[string]any{"bucket": strings.Repeat("a", 64)}, "bucket"},
		{"bucket upper case", map[string]any{"bucket": "Bucket"}, "bucket"},
		{"bucket leading dash", map[string]any{"bucket": "-abc"}, "bucket"},
		{"bucket trailing underscore", map[string]any{"bucket": "abc_"}, "bucket"},
		{"bucket empty label", map[string]any{"bucket": "a..b"}, "bucket"},
		{"bucket dotted too long", map[string]any{"bucket": strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 31)}, "bucket"},
		{"bucket dotted label too long", map[string]any{"bucket": "a." + strings.Repeat("b", 64)}, "bucket"},
		{"bucket numeric", map[string]any{"bucket": 42}, "bucket"},
		{"bucket slash", map[string]any{"bucket": "a/b"}, "bucket"},
		{"endpoint numeric", map[string]any{"bucket": "t50-blobs", "endpoint": 443}, "endpoint"},
		{"anonymous string", map[string]any{"bucket": "t50-blobs", "anonymous": "true", "endpoint": "http://fake:4443"}, "anonymous"},
		{"region key", map[string]any{"bucket": "t50-blobs", "region": "us"}, "region"},
		{"loose private key", map[string]any{"bucket": "t50-blobs", "private_key": "-----BEGIN PRIVATE KEY-----" + gcsMarker}, "private_key"},
		{"foreign marker with a value", map[string]any{"bucket": "t50-blobs", "private_key_set": gcsMarker}, "private_key_set"},
		{"credentials object", map[string]any{"bucket": "t50-blobs", "credentials_json": map[string]any{"private_key_id": gcsMarker}}, "credentials_json"},
		{"credentials number", map[string]any{"bucket": "t50-blobs", "credentials_json": 7}, "credentials_json"},
		{"credentials array", map[string]any{"bucket": "t50-blobs", "credentials_json": []any{gcsMarker}}, "credentials_json"},
		{"credentials bool", map[string]any{"bucket": "t50-blobs", "credentials_json": true}, "credentials_json"},
		{"credentials null", map[string]any{"bucket": "t50-blobs", "credentials_json": nil}, "credentials_json"},
		{"credentials too large", map[string]any{"bucket": "t50-blobs", "credentials_json": oversized}, "credentials_json"},
		{"anonymous without endpoint", map[string]any{"bucket": "t50-blobs", "anonymous": true}, "anonymous"},
		{"anonymous with credentials", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443", "credentials_json": sa}, "anonymous"},
		{"anonymous endpoint path", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443/x"}, "endpoint"},
		{"anonymous endpoint query", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443?a=1"}, "endpoint"},
		{"anonymous endpoint empty query", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443?"}, "endpoint"},
		{"anonymous endpoint fragment", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://fake:4443#f"}, "endpoint"},
		{"anonymous endpoint userinfo", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://u:" + gcsMarker + "@fake:4443"}, "endpoint"},
		{"anonymous endpoint scheme", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "ftp://fake:21"}, "endpoint"},
		{"anonymous endpoint no host", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://"}, "endpoint"},
		{"anonymous endpoint not a url", map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": "fake:4443"}, "endpoint"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := storage.ValidateGCSConfig(tc.cfg, adcPolicy(), storage.GCSValidateOptions{})
			requireConfigError(t, err, tc.key, "u:", "-----BEGIN")
			assert.NotContains(t, err.Error(), "CHECK")
		})
	}
}

// CA4: a credential that is not a plain service account key is refused
// without ever contacting a URL it names.
func TestValidateGCSConfig_CredentialsJSON_Hostile(t *testing.T) {
	nn := newNoNetwork(t)
	listener := nn.url()
	pk, _ := json.Marshal(testPrivateKeyPEM(t))
	base := []string{`"private_key_id":"` + gcsMarker + `"`, `"private_key":` + string(pk), `"client_email":"t50-sa@p.iam.gserviceaccount.com"`}
	sa := func(members ...string) string { return saJSON(append(append([]string{}, base...), members...)...) }

	hostile := map[string]string{
		"not json":               gcsMarker + ` this is not json`,
		"truncated":              `{"type":"service_account","private_key_id":"` + gcsMarker,
		"trailing data":          validSA(t) + `{"x":1}`,
		"top-level array":        `["` + gcsMarker + `"]`,
		"top-level string":       `"` + gcsMarker + `"`,
		"bom":                    "\xef\xbb\xbf" + validSA(t),
		"external account":       `{"type":"external_account","audience":"` + gcsMarker + `","subject_token_type":"x","token_url":"` + listener + `/token","credential_source":{"url":"` + listener + `/src"}}`,
		"authorized user":        sa(`"type":"authorized_user"`, `"refresh_token":"x"`, `"token_uri":"`+listener+`"`),
		"impersonated":           sa(`"type":"impersonated_service_account"`, `"service_account_impersonation_url":"`+listener+`"`),
		"gdch":                   sa(`"type":"gdch_service_account"`, `"token_uri":"`+listener+`"`),
		"type upper case":        sa(`"type":"SERVICE_ACCOUNT"`),
		"type missing":           sa(),
		"type not a string":      sa(`"type":1`),
		"type duplicated sa 1st": sa(`"type":"service_account"`, `"type":"external_account"`),
		"type duplicated sa 2nd": sa(`"type":"external_account"`, `"type":"service_account"`),
		"type capitalized dup":   sa(`"type":"service_account"`, `"Type":"external_account"`),
		"Type capitalized":       sa(`"Type":"service_account"`),
		"TOKEN_URI capitalized":  sa(`"type":"service_account"`, `"TOKEN_URI":"`+listener+`"`),
		"token_uri dup case":     sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com/token"`, `"TOKEN_URI":"`+listener+`"`),
		"client_email cap":       sa(`"type":"service_account"`, `"Client_Email":"x@y"`),
		"web section":            sa(`"type":"service_account"`, `"web":{"redirect_uris":["x"],"token_uri":"`+listener+`"}`),
		"installed section":      sa(`"type":"service_account"`, `"installed":{"redirect_uris":["x"],"token_uri":"`+listener+`"}`),
		"Web capitalized":        sa(`"type":"service_account"`, `"WEB":{"token_uri":"`+listener+`"}`),
		"nested duplicate":       sa(`"type":"service_account"`, `"x":{"a":1,"A":2}`),
		"token_uri listener":     sa(`"type":"service_account"`, `"token_uri":"`+listener+`/token"`),
		"token_uri lookalike":    sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com.attacker.example/token"`),
		"token_uri http":         sa(`"type":"service_account"`, `"token_uri":"http://oauth2.googleapis.com/token"`),
		"token_uri userinfo":     sa(`"type":"service_account"`, `"token_uri":"https://u:p@oauth2.googleapis.com/token"`),
		"token_uri port":         sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com:8443/token"`),
		"token_uri query":        sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com/token?x=1"`),
		"token_uri fragment":     sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com/token#f"`),
		"token_uri other path":   sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com/other"`),
		"token_uri not string":   sa(`"type":"service_account"`, `"token_uri":5`),
		"universe listener":      sa(`"type":"service_account"`, `"universe_domain":"`+listener+`"`),
		"universe lookalike":     sa(`"type":"service_account"`, `"universe_domain":"oauth2.googleapis.com.attacker.example"`),
		"universe other":         sa(`"type":"service_account"`, `"universe_domain":"example.com"`),
	}
	for name, raw := range hostile {
		t.Run(name, func(t *testing.T) {
			for _, cfg := range []map[string]any{
				{"bucket": "t50-blobs", "credentials_json": raw},
				{"bucket": "t50-blobs", "credentials_json": raw, "endpoint": "https://storage.googleapis.com"},
			} {
				err := storage.ValidateGCSConfig(cfg, adcPolicy(), storage.GCSValidateOptions{})
				requireConfigError(t, err, "credentials_json", listener, "attacker", "T50-")
			}
		})
	}

	// The invalid-JSON message is fixed: no character of the input, not even
	// the one a json.SyntaxError would quote.
	err := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "credentials_json": hostile["not json"]}, adcPolicy(), storage.GCSValidateOptions{})
	require.Error(t, err)
	assert.Equal(t, "credentials_json: is not valid JSON", err.Error())

	accepted := map[string]string{
		"minimal":              sa(`"type":"service_account"`),
		"legacy token uri":     sa(`"type":"service_account"`, `"token_uri":"https://accounts.google.com/o/oauth2/token"`),
		"v4 token uri":         sa(`"type":"service_account"`, `"token_uri":"https://www.googleapis.com/oauth2/v4/token"`),
		"explicit 443":         sa(`"type":"service_account"`, `"token_uri":"https://oauth2.googleapis.com:443/token"`),
		"empty token uri":      sa(`"type":"service_account"`, `"token_uri":""`),
		"empty universe":       sa(`"type":"service_account"`, `"universe_domain":""`),
		"unknown extra fields": sa(`"type":"service_account"`, `"project_id":"p"`, `"client_x509_cert_url":"https://www.googleapis.com/robot/v1/metadata/x509/x"`),
	}
	for name, raw := range accepted {
		assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "credentials_json": raw}, adcPolicy(), storage.GCSValidateOptions{}), name)
	}
}

// CA33, CA4 (d, f), CA6 (d): where each mode's token may go.
func TestValidateGCSConfig_Endpoint(t *testing.T) {
	nn := newNoNetwork(t)
	listener := nn.url()
	listenerHost := strings.TrimPrefix(listener, "http://")
	sa := validSA(t)

	deceptive := []string{
		"https://storage.googleapis.com.attacker.example",
		"https://attacker.example#@storage.googleapis.com",
		"https://user@storage.googleapis.com",
		"https://storage.googleapis.com:8443",
		"https://storage.googleapis.com:",
		"https:// STORAGE.googleapis.com ",
		"https://[::1]",
		"https://169.254.169.254",
		"https://2130706433",
		"https://other.pkg.dev.attacker.example",
		"https://" + listenerHost,
		listener,
		"http://storage.googleapis.com",
		"https://storage.googleapis.com/x",
		"https://storage.googleapis.com?a=1",
		"https://storage.googleapis.com#f",
		"https://x.googleapis.com@" + listenerHost,
	}
	for _, ep := range deceptive {
		t.Run("adc "+ep, func(t *testing.T) {
			err := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": ep}, adcPolicy(), storage.GCSValidateOptions{})
			requireConfigError(t, err, "endpoint", ep, listenerHost, "attacker")
		})
		t.Run("json "+ep, func(t *testing.T) {
			err := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": ep, "credentials_json": sa}, adcPolicy(), storage.GCSValidateOptions{})
			requireConfigError(t, err, "endpoint", ep, listenerHost, "attacker")
		})
	}

	// A wildcard ADC list still holds to the grammar.
	wide := cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.googleapis.com", "storage.googleapis.com"}}
	for _, ep := range []string{"https://t50-gcs.googleapis.com/x", "https://t50-gcs.googleapis.com?x", "http://t50-gcs.googleapis.com"} {
		requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": ep}, wide, storage.GCSValidateOptions{}), "endpoint")
	}
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": "https://t50-gcs.googleapis.com"}, wide, storage.GCSValidateOptions{}))

	// JSON mode: the token only goes to Google, whatever the ADC list says,
	// and the message names endpoint and Google's hosts, not allowed_hosts.
	listed := cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", "attacker.example"}}
	err := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": "https://attacker.example", "credentials_json": sa}, listed, storage.GCSValidateOptions{})
	requireConfigError(t, err, "endpoint")
	assert.Contains(t, err.Error(), "googleapis.com")
	assert.NotContains(t, err.Error(), "allowed_hosts")
	for _, ep := range []string{"", "https://storage.googleapis.com", "https://storage.googleapis.com:443", "https://t50-gcs.googleapis.com"} {
		assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": ep, "credentials_json": sa},
			cloudauth.Policy{}, storage.GCSValidateOptions{}), "json mode does not depend on the ADC provider: %q", ep)
	}

	// ADC with the default list: even the public endpoint is not listed.
	defaults := cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}}
	for _, ep := range []string{"", "https://storage.googleapis.com"} {
		err := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": ep}, defaults, storage.GCSValidateOptions{})
		requireConfigError(t, err, "endpoint")
		assert.Contains(t, err.Error(), "outbound.cloud_auth.gcp.allowed_hosts")
	}

	// ADC with the provider off.
	off := cloudauth.Policy{Enabled: false, AllowedHosts: []string{"storage.googleapis.com"}}
	err = storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs"}, off, storage.GCSValidateOptions{})
	requireConfigError(t, err, "outbound.cloud_auth.gcp.enabled")
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "credentials_json": sa}, off, storage.GCSValidateOptions{}))
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "anonymous": true, "endpoint": listener}, off, storage.GCSValidateOptions{}))
}

// Readers see an endpoint the API accepted exactly as it was saved, and an
// endpoint is served unchanged only when the API would accept it (R4; A-bis1
// of T20 bis). Anonymous mode has the widest endpoint grammar (http and any
// host), so it bounds every mode.
func TestValidateGCSConfig_AcceptedEndpointServedAsStored(t *testing.T) {
	newNoNetwork(t)
	off := cloudauth.Policy{}
	for _, ep := range []string{
		"https://storage.googleapis.com", "https://storage.googleapis.com/", "https://storage.googleapis.com:443",
		"https://storage.googleapis.com:", "HTTPS://Storage.GoogleAPIs.com", "Http://fake:4443/", "http://fake:4443",
		"http://127.0.0.1:4443", "https://[::1]:4443", "http://[fe80::1]", "https://t50-gcs.googleapis.com",
		"https://u:" + gcsMarker + "@storage.googleapis.com", "u:" + gcsMarker + "@fake", "//fake:4443", "fake:4443",
		"https://storage.googleapis.com/x", "https://storage.googleapis.com/%2F", "https://storage.googleapis.com?a=1",
		"https://storage.googleapis.com?", "https://storage.googleapis.com#f", "https://storage.googleapis.com#",
		"https://attacker.example#@storage.googleapis.com", "ftp://fake", "https:///x", "https://", "https://:443",
		"https:fake", "https://host:port%zz", " https://storage.googleapis.com",
	} {
		accepted := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": ep, "anonymous": true}, off, storage.GCSValidateOptions{}) == nil
		got, served := domain.RedactedBlobStore(domain.BlobStore{Type: "gcs", Config: map[string]any{"endpoint": ep}}).Config["endpoint"]
		if accepted {
			assert.True(t, served && got == ep, "accepted %q is served as %q", ep, got)
		}
		if served && got == ep {
			assert.True(t, accepted, "%q is served unchanged but the API refuses it", ep)
		}
	}
}

// The validator's options: what an Update checks before the merge, what it
// skips when no target key changed, and what a persisted row is held to.
func TestValidateGCSConfig_Options(t *testing.T) {
	newNoNetwork(t)
	off := cloudauth.Policy{}

	shape := storage.GCSValidateOptions{Shape: true}
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "ab"}, off, shape), "shape only looks at keys and types")
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"credentials_json_set": true, "secret_key_set": true}, off, shape), "markers are dropped, not refused")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"credentials_json": nil}, off, shape), "credentials_json")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"credentials_json": map[string]any{}}, off, shape), "credentials_json")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"region": "x"}, off, shape), "region")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"anonymous": "true"}, off, shape), "anonymous")

	skip := storage.GCSValidateOptions{SkipPolicy: true}
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs"}, off, skip), "(f) and (g) are skipped")
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": "https://attacker.example"}, off, skip))
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com/x"}, off, skip), "endpoint")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "ab"}, off, skip), "bucket")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "credentials_json": validSA(t), "endpoint": "https://attacker.example"}, off, skip), "endpoint")

	persisted := storage.GCSValidateOptions{Persisted: true}
	assert.NoError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "region": "x", "anonymous": true, "endpoint": "http://fake:4443"}, off, persisted),
		"a persisted row is not held to the closed list")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs"}, off, persisted), "outbound.cloud_auth.gcp.enabled")
	requireConfigError(t, storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", "credentials_json": map[string]any{"type": "service_account"}}, adcPolicy(), persisted), "credentials_json")
}

// The reasons never repeat a URL or any part of the credential.
func TestValidateGCSConfig_MessagesNeverEcho(t *testing.T) {
	newNoNetwork(t)
	secretURL := "https://u:" + gcsMarker + "@" + gcsMarker + ".example/" + gcsMarker + "?" + gcsMarker + "#" + gcsMarker
	for _, cfg := range []map[string]any{
		{"bucket": gcsMarker},
		{"bucket": "t50-blobs", "endpoint": secretURL},
		{"bucket": "t50-blobs", "endpoint": secretURL, "anonymous": true},
		{"bucket": "t50-blobs", "endpoint": secretURL, "credentials_json": validSA(t)},
		{"bucket": "t50-blobs", "credentials_json": gcsMarker},
		{"bucket": "t50-blobs", "credentials_json": `{"type":"` + gcsMarker + `"}`},
		{"bucket": "t50-blobs", "credentials_json": `{"type":"service_account","token_uri":"` + secretURL + `"}`},
		{"bucket": "t50-blobs", "credentials_json": `{"type":"service_account","universe_domain":"` + gcsMarker + `"}`},
		{"bucket": "t50-blobs", "anonymous": gcsMarker},
		{"bucket": "t50-blobs", "endpoint": map[string]any{"x": gcsMarker}},
	} {
		err := storage.ValidateGCSConfig(cfg, adcPolicy(), storage.GCSValidateOptions{})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), gcsMarker)
		assert.NotContains(t, err.Error(), "://")
	}
	// A key name that is not a plain identifier is not echoed either.
	err := storage.ValidateGCSConfig(map[string]any{"bucket": "t50-blobs", gcsMarker + " <x>": "y"}, adcPolicy(), storage.GCSValidateOptions{})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "<x>")
}

func TestGCSMode(t *testing.T) {
	assert.Equal(t, "adc", storage.GCSMode(map[string]any{"bucket": "b"}))
	assert.Equal(t, "adc", storage.GCSMode(map[string]any{"bucket": "b", "credentials_json": ""}))
	assert.Equal(t, "adc", storage.GCSMode(nil))
	assert.Equal(t, "json", storage.GCSMode(map[string]any{"credentials_json": "{}"}))
	assert.Equal(t, "anonymous", storage.GCSMode(map[string]any{"anonymous": true, "endpoint": "http://x"}))
	assert.Equal(t, "anonymous", storage.GCSMode(map[string]any{"anonymous": true, "credentials_json": "{}"}))
}

func TestGCSEndpointHost(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                      "storage.googleapis.com",
		"https://storage.googleapis.com":        "storage.googleapis.com",
		"https://STORAGE.googleapis.com:443/":   "storage.googleapis.com",
		"http://fake:4443":                      "fake:4443",
		"https://u:" + gcsMarker + "@h.example": "h.example",
		"https://h.example/" + gcsMarker:        "h.example",
		"https://h.example?" + gcsMarker:        "h.example",
		"not a url " + gcsMarker:                "invalid",
		"https://" + strings.Repeat("a", 300):   "invalid",
		"https://bad_host<" + gcsMarker + ">":   "invalid",
	} {
		assert.Equal(t, want, storage.GCSEndpointHost(map[string]any{"endpoint": raw}), raw)
	}
	assert.Equal(t, "invalid", storage.GCSEndpointHost(map[string]any{"endpoint": 5}))
}
