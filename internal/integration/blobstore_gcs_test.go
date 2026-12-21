//go:build integration

// gcs blob stores end to end (spec 50): the real router and database, the
// cloudauth policy and a fake ADC source (cloudauthtest), and a fake Google
// (token endpoint and bucket) installed under the store's gate with
// storage.SetGCSTransportForTest — no request leaves the process. The policy,
// the token source and the hook are process-wide: none of these tests runs
// in parallel, and each puts them back on cleanup.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil/pgtest"
)

const (
	t50Mark    = "T50-SECRET-MARK"
	t50SAEmail = "t50-sa@t50-project.iam.gserviceaccount.com"
	t50Emu     = "http://fake-gcs.t50.test:4443"
)

var t50Policy = cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", garHost, "storage.googleapis.com"}}

var (
	t50KeyOnce sync.Once
	t50KeyPEM  string
)

// t50Key is a service account key made for this test binary, with the
// marker in private_key_id and a recognizable client_email.
func t50Key(t *testing.T) string {
	t.Helper()
	t50KeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		t50KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	pk, _ := json.Marshal(t50KeyPEM)
	return `{"type":"service_account","private_key_id":"` + t50Mark + `-kid","private_key":` + string(pk) +
		`,"client_email":"` + t50SAEmail + `"}`
}

// fakeGoogle answers a gcs store under its gate: Google's token endpoint and
// a bucket that takes uploads and serves them back — or, per mode, refuses
// access ("denied", naming the account and the marker the way Google's
// message names the account) or does not exist ("missing").
type fakeGoogle struct {
	mu      sync.Mutex
	objects map[string][]byte
	hits    []string
	mode    atomic.Value
}

func useFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	f := &fakeGoogle{objects: map[string][]byte{}}
	f.mode.Store("")
	t.Cleanup(storage.SetGCSTransportForTest(f))
	return f
}

func (f *fakeGoogle) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.hits)
}

func (f *fakeGoogle) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	f.mu.Lock()
	f.hits = append(f.hits, req.Method+" "+req.URL.Host+req.URL.Path)
	f.mu.Unlock()
	mode, _ := f.mode.Load().(string)
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	apiErr := func(code int, reason, msg string) {
		rec.WriteHeader(code)
		_, _ = fmt.Fprintf(rec, `{"error":{"code":%d,"message":%q,"errors":[{"message":%q,"reason":%q}]}}`, code, msg, msg, reason)
	}
	p := req.URL.Path
	switch {
	case req.URL.Host == "oauth2.googleapis.com":
		_, _ = rec.WriteString(`{"access_token":"t50-key-tok-1","token_type":"Bearer","expires_in":3600}`)
	case mode == "denied":
		apiErr(http.StatusForbidden, "forbidden", t50SAEmail+" does not have storage.objects.create access. "+t50Mark+" t52-detail-1")
	case mode == "missing":
		apiErr(http.StatusNotFound, "notFound", "The specified bucket does not exist.")
	case strings.HasPrefix(p, "/upload/storage/v1/b/"):
		name, data, ok := multipartUpload(req.Header.Get("Content-Type"), body)
		if !ok {
			name, data = req.URL.Query().Get("name"), body
		}
		f.mu.Lock()
		f.objects[name] = data
		f.mu.Unlock()
		_, _ = fmt.Fprintf(rec, `{"kind":"storage#object","bucket":"t50-blobs","name":%q,"size":"%d","generation":"1","metageneration":"1"}`, name, len(data))
	case strings.HasSuffix(p, "/o") && req.Method == http.MethodGet:
		_, _ = rec.WriteString(`{"kind":"storage#objects","items":[]}`)
	case strings.HasPrefix(p, "/storage/v1/b/") && req.Method == http.MethodGet:
		apiErr(http.StatusNotFound, "notFound", "No such object")
	default:
		apiErr(http.StatusNotFound, "notFound", "No such object")
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// multipartUpload reads a JSON API multipart upload: the object's metadata
// (its name) and its media.
func multipartUpload(contentType string, body []byte) (string, []byte, bool) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mt, "multipart/") {
		return "", nil, false
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	metaPart, err := mr.NextPart()
	if err != nil {
		return "", nil, false
	}
	var meta struct {
		Name string `json:"name"`
	}
	if json.NewDecoder(metaPart).Decode(&meta) != nil {
		return "", nil, false
	}
	mediaPart, err := mr.NextPart()
	if err != nil {
		return "", nil, false
	}
	media, err := io.ReadAll(mediaPart)
	if err != nil {
		return "", nil, false
	}
	return meta.Name, media, true
}

// t50Secrets are what no answer to a non-admin, and no blob store answer at
// all, may carry.
var t50Secrets = []string{t50Mark, "t50-key-tok", "t52-tok-", "t52-detail-", "BEGIN PRIVATE KEY", "private_key_id"}

func assertNoT50Secret(t *testing.T, body []byte, label string) {
	t.Helper()
	for _, s := range t50Secrets {
		assert.NotContains(t, string(body), s, label)
	}
}

func jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// createGCSStore creates a gcs blob store as admin, deletes it on cleanup
// and returns its ID.
func createGCSStore(t *testing.T, admin, name string, cfg map[string]any) string {
	t.Helper()
	return createStore(t, admin, "gcs", name, cfg)
}

func createStore(t *testing.T, admin, typ, name string, cfg map[string]any) string {
	t.Helper()
	code, _, body := doAs(t, http.MethodPost, "/service/rest/v1/blobstores/"+typ, admin, jsonBody(t, map[string]any{"name": name, "config": cfg}))
	require.Equal(t, http.StatusCreated, code, "%s", body)
	t.Cleanup(func() { _, _, _ = doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/"+name, admin, nil) })
	var created struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(body, &created))
	require.NotEmpty(t, created.ID)
	return created.ID
}

// createRepoOn creates a repository whose blobs go to the blob store with ID
// storeID.
func createRepoOn(t *testing.T, admin, format, typ, name, storeID string, extra map[string]any) {
	t.Helper()
	body := map[string]any{"name": name, "online": true, "blobStoreId": storeID}
	for k, v := range extra {
		body[k] = v
	}
	code, _, raw := doAs(t, http.MethodPost, "/service/rest/v1/repositories/"+format+"/"+typ, admin, jsonBody(t, body))
	require.Equal(t, http.StatusCreated, code, "%s", raw)
	t.Cleanup(func() { _, _, _ = doAs(t, http.MethodDelete, "/service/rest/v1/repositories/"+name, admin, nil) })
}

func blobStoresJSON(t *testing.T, admin string) string {
	t.Helper()
	code, _, body := doAs(t, http.MethodGet, "/service/rest/v1/blobstores", admin, nil)
	require.Equal(t, http.StatusOK, code)
	return string(body)
}

func doBasic(t *testing.T, method, p, user, pass string, body []byte) int {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, server(t).URL+p, rd)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// tryAs is doAs for a request the server may cut short: a transport error
// is returned, not failed on.
func tryAs(t *testing.T, method, p, token string, body []byte) (int, []byte, error) {
	t.Helper()
	req, err := http.NewRequest(method, server(t).URL+p, bytes.NewReader(body))
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

// publisherUser creates a non-admin user ("a-publish") who may read and
// write the given repositories and nothing else — one content-selector
// privilege per repository — and returns its token.
func publisherUser(t *testing.T, admin, username string, repos ...string) string {
	t.Helper()
	var privIDs, cleanup []string
	for _, repo := range repos {
		cs, _ := json.Marshal(map[string]any{"name": username + "-cs-" + repo, "expression": `repository == "` + repo + `"`})
		csID := createdID(t, authReq(t, http.MethodPost, "/service/rest/v1/security/content-selectors", bytes.NewReader(cs), admin))
		priv, _ := json.Marshal(map[string]any{"name": username + "-priv-" + repo, "type": "repository-content-selector",
			"contentSelectorId": csID, "attrs": map[string]any{"actions": []string{"read", "browse", "write"}}})
		privID := createdID(t, authReq(t, http.MethodPost, "/service/rest/v1/security/privileges", bytes.NewReader(priv), admin))
		privIDs = append(privIDs, privID)
		cleanup = append(cleanup, "/service/rest/v1/security/privileges/"+privID, "/service/rest/v1/security/content-selectors/"+csID)
	}
	role, _ := json.Marshal(map[string]any{"name": username + "-role", "privileges": privIDs})
	roleID := createdID(t, authReq(t, http.MethodPost, "/service/rest/v1/security/roles", bytes.NewReader(role), admin))
	user, _ := json.Marshal(map[string]any{"userId": username, "emailAddress": username + "@example.com",
		"password": "pubPass123!", "status": "active", "roles": []string{roleID}})
	resp := authReq(t, http.MethodPost, "/service/rest/v1/security/users", bytes.NewReader(user), admin)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%s", raw)
	t.Cleanup(func() {
		for _, p := range append([]string{"/service/rest/v1/security/users/" + username, "/service/rest/v1/security/roles/" + roleID}, cleanup...) {
			d := authReq(t, http.MethodDelete, p, nil, admin)
			d.Body.Close()
		}
	})
	_, err := pgtest.Pool(t).Exec(context.Background(),
		`UPDATE users SET tokens_valid_after = now() - interval '1 minute' WHERE username = $1`, username)
	require.NoError(t, err)
	return login(t, username, "pubPass123!")
}

// Spec 50, CA1 and CA2: an admin creates, reads, edits and deletes a gcs
// store; a non-admin and an anonymous caller cannot create one; the row's
// type wins over the URL's; a store in use is refused like an s3 one.
func TestBlobStoreGCS_AuthzAndCreate(t *testing.T) {
	server(t)
	cloudauthtest.Configure(t, t50Policy)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	useFakeGoogle(t)
	admin := login(t, "admin", "admin123")
	dev := loginAsDeveloper(t, admin, "t50-ca2-dev")

	cfg := map[string]any{"bucket": "t50-blobs", "endpoint": t50Emu, "anonymous": true}
	before := blobStoresJSON(t, admin)
	code, _, _ := doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", "", jsonBody(t, map[string]any{"name": "t50-gcs", "config": cfg}))
	assert.Equal(t, http.StatusUnauthorized, code)
	code, _, _ = doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", dev, jsonBody(t, map[string]any{"name": "t50-gcs", "config": cfg}))
	assert.Equal(t, http.StatusForbidden, code)
	code, _, _ = doAs(t, http.MethodGet, "/service/rest/v1/blobstores", "", nil)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Equal(t, before, blobStoresJSON(t, admin), "nothing created")

	gcsID := createGCSStore(t, admin, "t50-gcs", cfg)
	for _, p := range []string{"/service/rest/v1/blobstores", "/service/rest/v1/blobstores/t50-gcs", "/api/v1/blob-stores/t50-gcs/usage"} {
		code, _, body := doAs(t, http.MethodGet, p, admin, nil)
		require.Equal(t, http.StatusOK, code, p)
		assert.Contains(t, string(body), `"type":"gcs"`, p)
	}
	code, _, body := doAs(t, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-gcs", admin, jsonBody(t, map[string]any{"quotaBytes": 1 << 30}))
	assert.Equal(t, http.StatusOK, code, "%s", body)
	code, _, body = doAs(t, http.MethodPut, "/service/rest/v1/blobstores/s3/t50-gcs", admin,
		jsonBody(t, map[string]any{"config": map[string]any{"bucket": "", "endpoint": t50Emu, "anonymous": true}}))
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Contains(t, string(body), "bucket")

	// In use: the same answer an s3 store in use gets.
	s3ID := createStore(t, admin, "s3", "t50-s3-inuse",
		map[string]any{"bucket": "b", "region": "us-east-1", "endpoint": "http://127.0.0.1:1", "access_key": "a", "secret_key": "s"})
	createRepoOn(t, admin, "raw", "hosted", "t50-raw-on-gcs", gcsID, nil)
	createRepoOn(t, admin, "raw", "hosted", "t50-raw-on-s3", s3ID, nil)
	gcsCode, _, _ := doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/t50-gcs", admin, nil)
	s3Code, _, _ := doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/t50-s3-inuse", admin, nil)
	assert.Equal(t, http.StatusConflict, gcsCode)
	assert.Equal(t, s3Code, gcsCode)

	_, _, _ = doAs(t, http.MethodDelete, "/service/rest/v1/repositories/t50-raw-on-gcs", admin, nil)
	code, _, _ = doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/t50-gcs", admin, nil)
	assert.Equal(t, http.StatusNoContent, code)
}

// Spec 50, CR15 and I15: the level-10 battery. Six requests, five actors;
// every refusal changes nothing, a refused connection test asks for no token
// and sends nothing, and no answer carries the key. The same battery over
// Basic, with an API token and with a revoked JWT.
func TestBlobStoreGCS_NegativeMatrix(t *testing.T) {
	server(t)
	cloudauthtest.Configure(t, t50Policy)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	google := useFakeGoogle(t)
	admin := login(t, "admin", "admin123")
	createGCSStore(t, admin, "t50-neg", map[string]any{"bucket": "t50-blobs", "endpoint": t50Emu, "anonymous": true})
	createGCSStore(t, admin, "t50-neg-json", map[string]any{"bucket": "t50-blobs", "credentials_json": t50Key(t)})

	dev := loginAsDeveloper(t, admin, "t50-neg-dev")
	mint := func(scope string) string {
		code, tok := mintToken(t, admin, `{"name":"t50-neg-`+scope+`","scopes":["`+scope+`"]}`)
		require.Equal(t, http.StatusCreated, code)
		return tok
	}
	actors := []struct {
		who, token string
		admin      bool
		write      bool
		del        bool
	}{
		{"anonymous", "", false, false, false},
		{"nx-developer", dev, false, false, false},
		{"admin read token", mint("read"), true, false, false},
		{"admin write token", mint("write"), true, true, false},
		{"admin delete token", mint("delete"), true, true, true},
	}
	anon := map[string]any{"bucket": "t50-blobs", "endpoint": t50Emu, "anonymous": true}
	for i, a := range actors {
		before := blobStoresJSON(t, admin)
		fetches, hits := tokens.Fetches(), google.count()
		refused := http.StatusForbidden
		if a.token == "" {
			refused = http.StatusUnauthorized
		}
		want := func(allowed bool, ok int) int {
			if allowed {
				return ok
			}
			return refused
		}

		newName := fmt.Sprintf("t50-neg-new-%d", i)
		code, _, body := doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", a.token, jsonBody(t, map[string]any{"name": newName, "config": anon}))
		assert.Equal(t, want(a.write, http.StatusCreated), code, "create as %s: %s", a.who, body)
		if code == http.StatusCreated {
			t.Cleanup(func() { _, _, _ = doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/"+newName, admin, nil) })
		}
		code, _, body = doAs(t, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-neg", a.token, jsonBody(t, map[string]any{"config": anon}))
		assert.Equal(t, want(a.write, http.StatusOK), code, "edit as %s: %s", a.who, body)

		delName := fmt.Sprintf("t50-neg-del-%d", i)
		createGCSStore(t, admin, delName, anon)
		code, _, body = doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/"+delName, a.token, nil)
		assert.Equal(t, want(a.del, http.StatusNoContent), code, "delete as %s: %s", a.who, body)

		code, _, body = doAs(t, http.MethodPost, "/api/v1/blobstores/test", a.token,
			jsonBody(t, map[string]any{"type": "gcs", "config": map[string]any{"bucket": "t50-blobs"}}))
		assert.Equal(t, want(a.write, http.StatusOK), code, "test as %s: %s", a.who, body)
		if a.write {
			assert.Contains(t, string(body), `"ok":true`)
		} else {
			assert.Equal(t, fetches, tokens.Fetches(), "a refused test asks for no token (%s)", a.who)
			assert.Equal(t, hits, google.count(), "a refused test sends nothing (%s)", a.who)
		}

		for _, p := range []string{"/api/v1/blobstores/t50-neg/compact?dry_run=true", "/api/v1/blobstores/recompute-usage"} {
			code, _, body = doAs(t, http.MethodPost, p, a.token, nil)
			assert.Equal(t, want(a.write, http.StatusOK), code, "%s as %s: %s", p, a.who, body)
			assertNoT50Secret(t, body, p)
		}
		for _, p := range []string{"/service/rest/v1/blobstores", "/service/rest/v1/blobstores/t50-neg-json", "/api/v1/blob-stores/t50-neg-json/usage"} {
			code, _, body = doAs(t, http.MethodGet, p, a.token, nil)
			if a.token == "" {
				assert.Equal(t, http.StatusUnauthorized, code, p)
				continue
			}
			assert.Equal(t, http.StatusOK, code, "%s as %s", p, a.who)
			assertNoT50Secret(t, body, p)
			assert.Contains(t, string(body), `"credentials_json_set":true`, p)
		}
		if !a.write {
			after := blobStoresJSON(t, admin)
			assert.Equal(t, strings.Count(before, `"name"`)+1, strings.Count(after, `"name"`),
				"%s: only the store this test created to delete is new", a.who)
			assert.NotContains(t, after, newName)
		}
	}

	// Basic with the developer's password and with its API token: refused
	// the same; a bad password, a made-up API token and a revoked JWT are
	// not even authenticated.
	code, devTok := mintToken(t, dev, `{"name":"t50-neg-dev-token"}`)
	require.Equal(t, http.StatusCreated, code)
	body := jsonBody(t, map[string]any{"name": "t50-neg-basic", "config": anon})
	assert.Equal(t, http.StatusForbidden, doBasic(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", "t50-neg-dev", "devPass123!", body))
	assert.Equal(t, http.StatusForbidden, doBasic(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", "t50-neg-dev", devTok, body))
	assert.Equal(t, http.StatusUnauthorized, doBasic(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", "t50-neg-dev", "wrong-password", body))
	code, _, _ = doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", "nxs_t50notatoken", body)
	assert.Equal(t, http.StatusUnauthorized, code)

	rst := authReq(t, http.MethodPut, "/service/rest/v1/security/users/t50-neg-dev/change-password",
		bytes.NewBufferString(`{"newPassword":"devPass456!x"}`), admin)
	rst.Body.Close()
	require.Equal(t, http.StatusNoContent, rst.StatusCode)
	_, err := pgtest.Pool(t).Exec(context.Background(),
		`UPDATE users SET tokens_valid_after = now() + interval '1 minute' WHERE username = 't50-neg-dev'`)
	require.NoError(t, err)
	for _, op := range []struct{ method, path string }{
		{http.MethodPost, "/service/rest/v1/blobstores/gcs"},
		{http.MethodPost, "/api/v1/blobstores/test"},
		{http.MethodGet, "/service/rest/v1/blobstores"},
	} {
		code, _, _ = doAs(t, op.method, op.path, dev, body)
		assert.Equal(t, http.StatusUnauthorized, code, "revoked JWT, %s %s", op.method, op.path)
	}
	code, _, _ = doAs(t, http.MethodGet, "/service/rest/v1/blobstores/t50-neg-basic", admin, nil)
	assert.Equal(t, http.StatusNotFound, code, "nothing was created")
}

// Spec 50, CA37 and R25: a gcs store refusing access, or a bucket that is
// gone, fails a non-admin's publish and download with the store's fixed text
// — no key, no service account, no token, no word of Google's — and with the
// code an S3 store refusing access gives for the same request.
func TestBlobStoreGCS_ArtifactErrors_NoSecrets(t *testing.T) {
	server(t)
	cloudauthtest.Configure(t, t50Policy)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	google := useFakeGoogle(t)
	admin := login(t, "admin", "admin123")

	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<Error><Code>AccessDenied</Code><Message>denied</Message></Error>`)
	}))
	t.Cleanup(s3.Close)
	npmUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, "t50 tarball bytes")
	}))
	t.Cleanup(npmUp.Close)

	stores := map[string]string{
		"gcs": createGCSStore(t, admin, "t50-art-gcs", map[string]any{"bucket": "t50-blobs", "credentials_json": t50Key(t)}),
		"s3": createStore(t, admin, "s3", "t50-art-s3",
			map[string]any{"bucket": "b", "region": "us-east-1", "endpoint": s3.URL, "access_key": "a", "secret_key": "s", "force_path_style": true}),
	}
	for be, id := range stores {
		createRepoOn(t, admin, "raw", "hosted", "t50-raw-"+be, id, nil)
		createRepoOn(t, admin, "maven2", "hosted", "t50-mvn-"+be, id, nil)
		createRepoOn(t, admin, "npm", "proxy", "t50-npm-"+be, id, map[string]any{"proxyConfig": map[string]any{"remote_url": npmUp.URL}})
	}
	publisher := publisherUser(t, admin, "t50-a-publish",
		"t50-raw-gcs", "t50-mvn-gcs", "t50-npm-gcs", "t50-raw-s3", "t50-mvn-s3", "t50-npm-s3")

	requests := []struct{ method, path string }{
		{http.MethodPut, "/repository/t50-raw-%s/f.txt"},
		{http.MethodPut, "/repository/t50-mvn-%s/org/t50/app/1.0/app-1.0.jar"},
		{http.MethodGet, "/repository/t50-npm-%s/t50pkg/-/t50pkg-1.0.0.tgz"},
	}
	// The gcs store is opened (and cached) while the bucket answers, so the
	// failures below happen where S3's do: on the operation, not on opening.
	code, _, body := doAs(t, http.MethodPut, "/repository/t50-raw-gcs/warm.txt", admin, []byte("t50 warm"))
	require.Equal(t, http.StatusCreated, code, "%s", body)

	for _, mode := range []string{"denied", "missing"} {
		google.mode.Store(mode)
		for _, rq := range requests {
			var payload []byte
			if rq.method == http.MethodPut {
				payload = []byte("t50 payload")
			}
			gcsCode, gcsBody, gcsErr := tryAs(t, rq.method, fmt.Sprintf(rq.path, "gcs"), publisher, payload)
			s3Code, _, s3Err := tryAs(t, rq.method, fmt.Sprintf(rq.path, "s3"), publisher, payload)
			label := mode + " " + rq.method + " " + rq.path
			t.Logf("%s: gcs %d %s (%v) / s3 %d (%v)", label, gcsCode, gcsBody, gcsErr, s3Code, s3Err)
			// A proxy that cannot cache what it is streaming cuts the
			// response (S3 and gcs alike): then both fail the same way.
			assert.Equal(t, s3Err != nil, gcsErr != nil, "%s: same outcome as S3", label)
			assert.Equal(t, s3Code, gcsCode, "%s: %s", label, gcsBody)
			if rq.method == http.MethodPut {
				assert.Contains(t, string(gcsBody), "gcs put: ", "%s: the store's fixed text", label)
			}
			assertNoT50Secret(t, gcsBody, label)
			for _, s := range []string{t50SAEmail, "credentials_json", "endpoint", "googleapi", "outbound.cloud_auth"} {
				assert.NotContains(t, string(gcsBody), s, label)
			}
		}
	}
}

// Spec 50, CR17 and I17: a gcs store on the server's ADC and a gcp proxy
// share one token and one negative cache — they fail together while the
// cache holds the failure and recover together after it, with one fetch.
func TestGCSStoreAndGCPProxy_ShareNegativeCache(t *testing.T) {
	gar, _, _ := useGAR(t)
	cloudauthtest.Configure(t, t50Policy)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	useFakeGoogle(t)
	admin := login(t, "admin", "admin123")
	createCloudProxy(t, "maven2", "t50-gar-mvn", garMavenBase)
	adcID := createGCSStore(t, admin, "t50-adc", map[string]any{"bucket": "t50-blobs"})
	createRepoOn(t, admin, "raw", "hosted", "t50-raw-adc", adcID, nil)

	storeOK := func(i int) bool {
		code, _, _ := doAs(t, http.MethodPut, fmt.Sprintf("/repository/t50-raw-adc/f%d.txt", i), admin, []byte("t50"))
		return code == http.StatusCreated
	}
	proxyOK := func() bool {
		code, _, _ := doAs(t, http.MethodGet, "/repository/t50-gar-mvn"+garJar, admin, nil)
		return code == http.StatusOK
	}

	assert.False(t, storeOK(0), "the store fails while ADC fails")
	assert.False(t, proxyOK(), "and so does the proxy")
	assert.Equal(t, 1, tokens.Fetches(), "one failed fetch, cached for both")

	tokens.SetFailing(false)
	assert.False(t, storeOK(1), "within the negative cache the store still fails")
	assert.False(t, proxyOK(), "and the proxy too")
	assert.Equal(t, 1, tokens.Fetches(), "no new fetch while the failure is cached")

	i := 2
	require.Eventually(t, func() bool { i++; return storeOK(i) }, 8*time.Second, 100*time.Millisecond, "the store recovers")
	assert.True(t, proxyOK(), "the proxy recovers with the same token")
	assert.Equal(t, 2, tokens.Fetches(), "one fetch after the cache expired, shared")
	assert.NotEmpty(t, gar.recorded())
}

// Spec 50, CA33 through the real router: with storage.googleapis.com listed
// by the operator, an ADC store on a look-alike endpoint is refused on
// create, edit and test, nothing is contacted, and the public endpoint is
// accepted; with the default list or the provider off it is refused too.
func TestBlobStoreGCS_HostileEndpoints(t *testing.T) {
	server(t)
	cloudauthtest.Configure(t, t50Policy)
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	google := useFakeGoogle(t)
	var hits atomic.Int32
	lst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(lst.Close)
	admin := login(t, "admin", "admin123")
	createGCSStore(t, admin, "t50-host-json", map[string]any{"bucket": "t50-blobs", "credentials_json": t50Key(t)})
	before := blobStoresJSON(t, admin)

	for _, ep := range []string{
		"https://storage.googleapis.com.attacker.example", "https://attacker.example#@storage.googleapis.com",
		"https://user@storage.googleapis.com", "https://storage.googleapis.com:8443", "https://storage.googleapis.com:",
		" https://STORAGE.googleapis.com ", "https://[::1]", "https://169.254.169.254", "https://2130706433",
		lst.URL, strings.Replace(lst.URL, "http://", "https://", 1), "http://storage.googleapis.com",
		"https://storage.googleapis.com/x", "https://storage.googleapis.com?a=1", "https://storage.googleapis.com#f",
	} {
		cfg := map[string]any{"bucket": "t50-blobs", "endpoint": ep}
		code, _, body := doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", admin, jsonBody(t, map[string]any{"name": "t50-host-adc", "config": cfg}))
		assert.Equal(t, http.StatusBadRequest, code, "create %q: %s", ep, body)
		code, _, body = doAs(t, http.MethodPut, "/service/rest/v1/blobstores/gcs/t50-host-json", admin,
			jsonBody(t, map[string]any{"config": map[string]any{"bucket": "t50-blobs", "endpoint": ep, "credentials_json": ""}}))
		assert.Equal(t, http.StatusBadRequest, code, "edit %q: %s", ep, body)
		code, _, body = doAs(t, http.MethodPost, "/api/v1/blobstores/test", admin, jsonBody(t, map[string]any{"type": "gcs", "config": cfg}))
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, string(body), `"ok":false`, ep)
		assert.NotContains(t, string(body), lst.URL)
	}
	assert.Equal(t, before, blobStoresJSON(t, admin), "nothing created or changed")
	assert.Zero(t, hits.Load())
	assert.Zero(t, google.count())
	assert.Zero(t, tokens.Fetches())

	for i, ep := range []string{"", "https://storage.googleapis.com", "https://storage.googleapis.com:443"} {
		name := fmt.Sprintf("t50-host-ok-%d", i)
		code, _, body := doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", admin, jsonBody(t, map[string]any{"name": name,
			"config": map[string]any{"bucket": "t50-blobs", "endpoint": ep}}))
		assert.Equal(t, http.StatusCreated, code, "%q: %s", ep, body)
		t.Cleanup(func() { _, _, _ = doAs(t, http.MethodDelete, "/service/rest/v1/blobstores/"+name, admin, nil) })
	}

	for name, pol := range map[string]cloudauth.Policy{
		"default list": {Enabled: true, AllowedHosts: []string{"*.pkg.dev"}},
		"provider off": {AllowedHosts: []string{"*.pkg.dev", "storage.googleapis.com"}},
	} {
		cloudauthtest.Configure(t, pol)
		code, _, body := doAs(t, http.MethodPost, "/service/rest/v1/blobstores/gcs", admin, jsonBody(t, map[string]any{"name": "t50-host-adc",
			"config": map[string]any{"bucket": "t50-blobs", "endpoint": ""}}))
		assert.Equal(t, http.StatusBadRequest, code, name)
		assert.Contains(t, string(body), "outbound.cloud_auth.gcp.", name)
	}
}

// Spec 50, R4 (T20 finding H2): a gcs row that reached the database without
// the handler — a restored backup, SQL — with keys outside the closed list
// of R2 (k) is still served to a non-admin with only bucket, endpoint,
// anonymous and credentials_json_set, in the list, the detail and usage. An
// endpoint outside the shape the API accepts, which may hide a secret that is
// not userinfo, is not served either (A-bis1 of T20 bis).
func TestBlobStoreGCS_RowOutsideClosedList_NotServed(t *testing.T) {
	server(t)
	admin := login(t, "admin", "admin123")
	dev := loginAsDeveloper(t, admin, "t50-h2-read")
	ctx := context.Background()

	rows := map[string]map[string]any{
		"t50-h2-loose": {
			"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com", "credentials_json": t50Key(t),
			"private_key": "-----BEGIN PRIVATE KEY-----\n" + t50Mark + "\n-----END PRIVATE KEY-----\n", "private_key_id": t50Mark,
		},
		"t50-h2-object":   {"bucket": "t50-blobs", "credentials_json": map[string]any{"private_key_id": t50Mark}, "x-extra": t50Mark},
		"t50-h2-noscheme": {"bucket": "t50-blobs", "anonymous": true, "endpoint": "u:" + t50Mark + "@t50-gcs-http"},
		"t50-h2-query":    {"bucket": "t50-blobs", "credentials_json": t50Key(t), "endpoint": "https://storage.googleapis.com/?key=" + t50Mark},
		"t50-h2-fragment": {"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://t50-gcs-http#" + t50Mark},
		"t50-h2-userinfo": {"bucket": "t50-blobs", "anonymous": true, "endpoint": "HTTP://u:" + t50Mark + "@t50-gcs-http:4443"},
	}
	want := map[string]map[string]any{
		"t50-h2-loose":    {"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com", "credentials_json_set": true},
		"t50-h2-object":   {"bucket": "t50-blobs"},
		"t50-h2-noscheme": {"bucket": "t50-blobs", "anonymous": true},
		"t50-h2-query":    {"bucket": "t50-blobs", "credentials_json_set": true},
		"t50-h2-fragment": {"bucket": "t50-blobs", "anonymous": true},
		"t50-h2-userinfo": {"bucket": "t50-blobs", "anonymous": true, "endpoint": "http://t50-gcs-http:4443"},
	}
	for name, cfg := range rows {
		_, err := pgtest.Pool(t).Exec(ctx, `INSERT INTO blob_stores (name, type, config) VALUES ($1, 'gcs', $2)`, name, jsonBody(t, cfg))
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = pgtest.Pool(t).Exec(ctx, `DELETE FROM blob_stores WHERE name = $1`, name) })
	}

	for _, tok := range []string{dev, admin} {
		code, _, body := doAs(t, http.MethodGet, "/service/rest/v1/blobstores", tok, nil)
		require.Equal(t, http.StatusOK, code)
		assertNoT50Secret(t, body, "list")
		var list []struct {
			Name   string         `json:"name"`
			Config map[string]any `json:"config"`
		}
		require.NoError(t, json.Unmarshal(body, &list))
		seen := 0
		for _, bs := range list {
			if w, ok := want[bs.Name]; ok {
				seen++
				assert.Equal(t, w, bs.Config, "list %s", bs.Name)
			}
		}
		assert.Equal(t, len(want), seen)

		for name, w := range want {
			code, _, body = doAs(t, http.MethodGet, "/service/rest/v1/blobstores/"+name, tok, nil)
			require.Equal(t, http.StatusOK, code, "%s", body)
			assertNoT50Secret(t, body, "detail "+name)
			var detail struct {
				Config map[string]any `json:"config"`
			}
			require.NoError(t, json.Unmarshal(body, &detail))
			assert.Equal(t, w, detail.Config, "detail %s", name)

			code, _, body = doAs(t, http.MethodGet, "/api/v1/blob-stores/"+name+"/usage", tok, nil)
			require.Equal(t, http.StatusOK, code, "%s", body)
			assertNoT50Secret(t, body, "usage "+name)
			var usage struct {
				Store struct {
					Config map[string]any `json:"config"`
				} `json:"store"`
			}
			require.NoError(t, json.Unmarshal(body, &usage))
			assert.Equal(t, w, usage.Store.Config, "usage %s", name)
		}
	}
}
