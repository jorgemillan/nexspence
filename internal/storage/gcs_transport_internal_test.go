package storage

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// These tests install a process-wide cloudauth policy and token source
// (cloudauthtest), and a process-wide transport hook: none of them may run
// in parallel.

const (
	gcsTestHost   = "storage.googleapis.com"
	gcsTestToken  = "oauth2.googleapis.com"
	gcsTestOther  = "t50-listener.example"
	gcsTestSAMail = "t50-sa@t50-project.iam.gserviceaccount.com"
)

var (
	internalKeyOnce sync.Once
	internalKeyPEM  string
)

// gcsTestSA is a service account key with a key made for this test binary.
func gcsTestSA(t testing.TB, extra ...string) string {
	t.Helper()
	internalKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		internalKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	pk, _ := json.Marshal(internalKeyPEM)
	members := append([]string{
		`"type":"service_account"`,
		`"private_key_id":"T50-SECRET-MARK-kid"`,
		`"private_key":` + string(pk),
		`"client_email":"` + gcsTestSAMail + `"`,
	}, extra...)
	return "{" + strings.Join(members, ",") + "}"
}

// recordedRequest is what the fake upstream saw.
type recordedRequest struct {
	host, method, path, auth string
}

// gcsUpstream is an HTTPS server answering for Google's hosts and a foreign
// one on :443, recording every request. It is installed under the gate with
// SetGCSTransportForTest, so a test exercises the real gate and auth layers.
type gcsUpstream struct {
	mu       sync.Mutex
	requests []recordedRequest
	handler  http.HandlerFunc // optional override for the storage host
	tokens   atomic.Int64
	// tokenScopes records the scope each JWT assertion asked for.
	tokenScopes []string
	// shortTokens issues tokens oauth2 treats as already expired.
	shortTokens bool
}

func newGCSUpstream(t *testing.T) *gcsUpstream {
	t.Helper()
	up := &gcsUpstream{}
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(up.serve),
		[]string{gcsTestHost, gcsTestToken, gcsTestOther, "t50-gcs.googleapis.com"})
	restore := SetGCSTransportForTest(client.Transport)
	t.Cleanup(restore)
	return up
}

func (up *gcsUpstream) serve(w http.ResponseWriter, r *http.Request) {
	up.mu.Lock()
	up.requests = append(up.requests, recordedRequest{host: r.Host, method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization")})
	h := up.handler
	up.mu.Unlock()
	switch {
	case r.Host == gcsTestToken && r.URL.Path == "/token":
		_ = r.ParseForm()
		up.mu.Lock()
		up.tokenScopes = append(up.tokenScopes, jwtScope(r.PostForm.Get("assertion")))
		expiresIn := "3600"
		if up.shortTokens {
			expiresIn = "1"
		}
		up.mu.Unlock()
		n := up.tokens.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"t50-json-tok-`+strconv.FormatInt(n, 10)+`","token_type":"Bearer","expires_in":`+expiresIn+`}`)
	case h != nil && r.Host != gcsTestOther:
		h(w, r)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// jwtScope decodes the scope claim of a JWT bearer assertion.
func jwtScope(assertion string) string {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Scope string `json:"scope"`
	}
	_ = json.Unmarshal(raw, &claims)
	return claims.Scope
}

func (up *gcsUpstream) seen() []recordedRequest {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]recordedRequest(nil), up.requests...)
}

func (up *gcsUpstream) to(host string) []recordedRequest {
	var out []recordedRequest
	for _, r := range up.seen() {
		if r.host == host {
			out = append(out, r)
		}
	}
	return out
}

func adcTestPolicy() cloudauth.Policy {
	return cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", gcsTestHost}}
}

func doGet(t *testing.T, c *http.Client, raw string) (status int, err error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	require.NoError(t, err)
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// CA36 (a): with the provider disabled nothing is fetched and nothing leaves.
func TestGCSGate_DisabledPolicy_NoTokenNoRequest(t *testing.T) {
	up := newGCSUpstream(t)
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: false, AllowedHosts: []string{gcsTestHost}})
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	c, err := newGCSHTTPClient(GCSModeADC, "")
	require.NoError(t, err)
	_, err = doGet(t, c.client, "https://"+gcsTestHost+"/storage/v1/b/t50-blobs/o")
	require.Error(t, err)
	assert.True(t, errors.Is(err, errGCSEndpointNotAllowed))
	assert.Zero(t, toks.Fetches(), "the gate runs before the token is asked for")
	assert.Empty(t, up.seen())
}

// CA36 (b): an allowed host gets the process identity's token.
func TestGCSGate_AllowedHost_SendsBearer(t *testing.T) {
	up := newGCSUpstream(t)
	cloudauthtest.Configure(t, adcTestPolicy())
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	c, err := newGCSHTTPClient(GCSModeADC, "")
	require.NoError(t, err)
	status, err := doGet(t, c.client, "https://"+gcsTestHost+"/storage/v1/b/t50-blobs/o")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, status)
	reqs := up.to(gcsTestHost)
	require.Len(t, reqs, 1)
	assert.Equal(t, "Bearer t52-tok-1", reqs[0].auth)
	assert.Equal(t, 1, toks.Fetches())
}

// CA36 (c): a redirect is not followed, and a request to the other host
// would not leave with the token either.
func TestGCSGate_Redirect302_OtherHost_NoAuthorization(t *testing.T) {
	up := newGCSUpstream(t)
	up.handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://"+gcsTestOther+"/steal")
		w.WriteHeader(http.StatusFound)
	}
	cloudauthtest.Configure(t, adcTestPolicy())
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	c, err := newGCSHTTPClient(GCSModeADC, "")
	require.NoError(t, err)
	status, err := doGet(t, c.client, "https://"+gcsTestHost+"/storage/v1/b/t50-blobs/o")
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, status, "the client hands the redirect back instead of following it")
	_, err = doGet(t, c.client, "https://"+gcsTestOther+"/steal")
	assert.True(t, errors.Is(err, errGCSEndpointNotAllowed))
	assert.Empty(t, up.to(gcsTestOther))
}

// CA36 (e): a policy change takes effect on the very next request.
func TestGCSGate_PolicyChangedHot_BlocksNextRequest(t *testing.T) {
	up := newGCSUpstream(t)
	cloudauthtest.Configure(t, adcTestPolicy())
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	c, err := newGCSHTTPClient(GCSModeADC, "")
	require.NoError(t, err)
	_, err = doGet(t, c.client, "https://"+gcsTestHost+"/a")
	require.NoError(t, err)
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	_, err = doGet(t, c.client, "https://"+gcsTestHost+"/b")
	assert.True(t, errors.Is(err, errGCSEndpointNotAllowed))
	assert.Len(t, up.to(gcsTestHost), 1)
	assert.Equal(t, 1, toks.Fetches())
}

// CA36 (i): a credentials_json store never sends its token outside Google,
// whatever the row says its endpoint is.
func TestGCSGate_JSON_EndpointListener_NoAuthorization(t *testing.T) {
	up := newGCSUpstream(t)
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{gcsTestOther}})
	c, err := newGCSHTTPClient(GCSModeJSON, gcsTestSA(t))
	require.NoError(t, err)
	_, err = doGet(t, c.client, "https://"+gcsTestOther+"/storage/v1/b/x/o")
	assert.True(t, errors.Is(err, errGCSEndpointNotAllowed))
	_, err = doGet(t, c.client, "http://"+gcsTestHost+"/storage/v1/b/x/o")
	assert.True(t, errors.Is(err, errGCSEndpointNotAllowed), "plain http is refused too")
	assert.Empty(t, up.to(gcsTestOther))
	assert.Zero(t, up.tokens.Load(), "no assertion is signed for a refused request")
}

// CA36 (h): a key naming a foreign token_uri never yields a client at all,
// so no assertion is ever posted.
func TestGCSGate_JSON_TokenURIInDescriptor_NoRequest(t *testing.T) {
	up := newGCSUpstream(t)
	for _, uri := range []string{"https://" + gcsTestOther + "/token", "https://oauth2.googleapis.com.attacker.example/token"} {
		_, err := newGCSHTTPClient(GCSModeJSON, gcsTestSA(t, `"token_uri":"`+uri+`"`))
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "T50-SECRET-MARK")
		assert.NotContains(t, err.Error(), uri)
	}
	_, err := newGCSHTTPClient(GCSModeJSON, gcsTestSA(t, `"TOKEN_URI":"https://`+gcsTestOther+`/token"`))
	require.Error(t, err)
	assert.Empty(t, up.seen())
}

// Neither a key-file store nor an anonymous one ever asks cloudauth for the
// process identity's token; anonymous requests carry no Authorization.
func TestGCSGate_AnonymousAndJSON_NeverCallCloudauth(t *testing.T) {
	up := newGCSUpstream(t)
	cloudauthtest.Configure(t, adcTestPolicy())
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})

	js, err := newGCSHTTPClient(GCSModeJSON, gcsTestSA(t))
	require.NoError(t, err)
	_, err = doGet(t, js.client, "https://"+gcsTestHost+"/storage/v1/b/x/o")
	require.NoError(t, err)

	anon, err := newGCSHTTPClient(GCSModeAnonymous, "")
	require.NoError(t, err)
	_, err = doGet(t, anon.client, "https://"+gcsTestOther+"/storage/v1/b/x/o")
	require.NoError(t, err)

	assert.Zero(t, toks.Fetches())
	storageReqs := up.to(gcsTestHost)
	require.Len(t, storageReqs, 1)
	assert.Equal(t, "Bearer t50-json-tok-1", storageReqs[0].auth)
	other := up.to(gcsTestOther)
	require.Len(t, other, 1)
	assert.Empty(t, other[0].auth)
	up.mu.Lock()
	assert.Equal(t, []string{gcsStorageScope}, up.tokenScopes, "PD1: the key's token is scoped to storage")
	up.mu.Unlock()
}

// The token client posts the signed assertion to the validated endpoint
// only: it follows no redirect (a 307 would re-post the assertion) and
// refuses any other host.
func TestGCSGate_JSONTokenClient_NoRedirect(t *testing.T) {
	up := newGCSUpstream(t)
	tc := gcsTokenClient("https://" + gcsTestToken + "/token")
	req, err := http.NewRequest(http.MethodPost, "https://"+gcsTestToken+"/redirect", strings.NewReader("assertion=x"))
	require.NoError(t, err)
	up.handler = nil
	// The token host answers 204 to anything but /token in this fake; a
	// redirect is simulated by asking the client to follow one directly.
	resp, err := tc.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotNil(t, tc.CheckRedirect)
	assert.ErrorIs(t, tc.CheckRedirect(req, nil), http.ErrUseLastResponse)

	other, err := http.NewRequest(http.MethodPost, "https://"+gcsTestOther+"/token", strings.NewReader("assertion=x"))
	require.NoError(t, err)
	resp, err = tc.Do(other)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)
	assert.Empty(t, up.to(gcsTestOther))
	assert.Equal(t, 5*time.Second, tc.Timeout)
}

// The chain forwards CloseIdleConnections to its base transport, which is
// what Client.Close of the SDK and Registry.Invalidate rely on (R13).
func TestGCSGate_CloseIdleConnections_Forwarded(t *testing.T) {
	counting := &countingCloser{}
	restore := SetGCSTransportForTest(counting)
	defer restore()
	for _, mode := range []string{GCSModeADC, GCSModeAnonymous} {
		c, err := newGCSHTTPClient(mode, "")
		require.NoError(t, err)
		c.client.CloseIdleConnections()
	}
	assert.Equal(t, int64(2), counting.closed.Load())
}

type countingCloser struct{ closed atomic.Int64 }

func (c *countingCloser) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not used")
}
func (c *countingCloser) CloseIdleConnections() { c.closed.Add(1) }

// The gate's and the auth layer's errors must not look retryable to the SDK:
// its retry predicate matches on text and on Temporary().
func TestGCSGate_ErrorsNotRetryable(t *testing.T) {
	for _, err := range []error{errGCSEndpointNotAllowed, &gcsTokenError{cause: errors.New("connection refused T50-SECRET-MARK")}} {
		msg := strings.ToLower(err.Error())
		for _, s := range []string{"connection refused", "connection reset", "broken pipe", "client connection lost", "server closed idle", "t50-secret-mark"} {
			assert.NotContains(t, msg, s)
		}
		_, temporary := err.(interface{ Temporary() bool })
		assert.False(t, temporary)
		uerr := &url.Error{Op: "Get", URL: "https://x", Err: err}
		assert.False(t, uerr.Temporary())
	}
}
