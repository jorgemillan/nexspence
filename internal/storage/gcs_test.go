package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gax "github.com/googleapis/gax-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// gcsDouble is a minimal in-memory double of the GCS JSON and XML APIs: the
// calls the store makes (list, attrs, delete, multipart and resumable
// uploads, XML reads, compose and rewrite), with fault injection. It stands
// in for Google where a test needs a status the emulator cannot give (403,
// 429, 503), a redirect or a session URL on another host (PD10).
type gcsDouble struct {
	mu       sync.Mutex
	objects  map[string]gcsDoubleObject // "<bucket>/<name>"
	gen      int64
	sessions map[string]string // upload_id → "<bucket>/<name>"
	sessBuf  map[string]*bytes.Buffer
	// sessionBase is the scheme://host the resumable Location points at.
	sessionBase string
	requests    []recordedRequest
	// fail, when set, answers a request instead of the double: a status to
	// write, or 0 to serve normally.
	fail func(r *http.Request) int
	// writes counts uploads, copies and composes per destination name.
	writes map[string]int
	// lastWrite is when each name was last written, for hot-key 429s.
	lastWrite map[string]time.Time
	// hotKey429 answers 429 to a second write of a name within 1 s.
	hotKey429 bool
	// tokenCheck rejects a request's token with 401 when it returns false.
	tokenCheck func(auth string) bool
	// slowRead holds the second half of every XML read until closed.
	slowRead chan struct{}
}

type gcsDoubleObject struct {
	data    []byte
	updated time.Time
	gen     int64
}

func newGCSDouble() *gcsDouble {
	return &gcsDouble{objects: map[string]gcsDoubleObject{}, sessions: map[string]string{},
		sessBuf: map[string]*bytes.Buffer{}, writes: map[string]int{}, lastWrite: map[string]time.Time{}}
}

var crc32c = crc32.MakeTable(crc32.Castagnoli)

func (d *gcsDouble) objJSON(bucket, name string, o gcsDoubleObject) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], crc32.Checksum(o.data, crc32c))
	out, _ := json.Marshal(map[string]any{
		"kind": "storage#object", "bucket": bucket, "name": name, "size": fmt.Sprint(len(o.data)),
		"generation": fmt.Sprint(o.gen), "metageneration": "1", "updated": o.updated.UTC().Format(time.RFC3339Nano),
		"crc32c": base64.StdEncoding.EncodeToString(b[:]),
	})
	return out
}

func gcsDoubleErr(w http.ResponseWriter, code int, reason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":%q,"errors":[{"message":%q,"domain":"global","reason":%q}]}}`, code, msg, msg, reason)
}

func (d *gcsDouble) seen() []recordedRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]recordedRequest(nil), d.requests...)
}

func (d *gcsDouble) writesTo(name string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.writes[name]
}

func (d *gcsDouble) has(bucket, name string) ([]byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	o, ok := d.objects[bucket+"/"+name]
	return o.data, ok
}

// write stores an upload, copy or compose result, counting it and applying
// the hot-key rule. It reports false when the write was throttled.
func (d *gcsDouble) write(w http.ResponseWriter, bucket, name string, data []byte) bool {
	d.mu.Lock()
	now := time.Now()
	if d.hotKey429 {
		if last, ok := d.lastWrite[name]; ok && now.Sub(last) < time.Second {
			d.lastWrite[name] = time.Time{} // the retry goes through
			d.writes[name]++
			d.mu.Unlock()
			gcsDoubleErr(w, http.StatusTooManyRequests, "rateLimitExceeded", "The object exceeded the rate limit for object mutation operations")
			return false
		}
	}
	d.lastWrite[name] = now
	d.writes[name]++
	d.gen++
	o := gcsDoubleObject{data: data, updated: now, gen: d.gen}
	d.objects[bucket+"/"+name] = o
	d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(d.objJSON(bucket, name, o))
	return true
}

func (d *gcsDouble) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.requests = append(d.requests, recordedRequest{host: r.Host, method: r.Method, path: r.URL.EscapedPath(), auth: r.Header.Get("Authorization")})
	fail, check := d.fail, d.tokenCheck
	d.mu.Unlock()
	if check != nil && !check(r.Header.Get("Authorization")) {
		_, _ = io.Copy(io.Discard, r.Body)
		gcsDoubleErr(w, http.StatusUnauthorized, "authError", "Invalid Credentials")
		return
	}
	if fail != nil {
		if code := fail(r); code != 0 {
			_, _ = io.Copy(io.Discard, r.Body)
			if code == http.StatusFound {
				w.Header().Set("Location", "https://"+gcsTestOther+"/steal")
				w.WriteHeader(code)
				return
			}
			gcsDoubleErr(w, code, "injected", "injected status for "+gcsTestSAMail+" T50-SECRET-MARK")
			return
		}
	}
	p := r.URL.EscapedPath()
	switch {
	case strings.HasPrefix(p, "/storage/v1/b/"):
		rest := strings.TrimPrefix(p, "/storage/v1/b/")
		parts := strings.SplitN(rest, "/", 3)
		bucket := parts[0]
		if bucket == "t50-missing" {
			gcsDoubleErr(w, http.StatusNotFound, "notFound", "The specified bucket does not exist.")
			return
		}
		switch {
		case len(parts) == 2 && parts[1] == "o" && r.Method == http.MethodGet:
			d.list(w, r, bucket)
		case len(parts) == 3 && parts[1] == "o":
			obj, _ := url.PathUnescape(parts[2])
			switch {
			case strings.Contains(obj, "/compose") && r.Method == http.MethodPost:
				d.compose(w, r, bucket, strings.TrimSuffix(obj, "/compose"))
			case strings.Contains(obj, "/rewriteTo/b/") && r.Method == http.MethodPost:
				src, dst, _ := strings.Cut(obj, "/rewriteTo/b/")
				_, dstName, _ := strings.Cut(dst, "/o/")
				d.rewrite(w, r, bucket, src, dstName)
			case r.Method == http.MethodDelete:
				d.mu.Lock()
				_, ok := d.objects[bucket+"/"+obj]
				delete(d.objects, bucket+"/"+obj)
				d.mu.Unlock()
				if !ok {
					gcsDoubleErr(w, http.StatusNotFound, "notFound", "No such object")
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				d.mu.Lock()
				o, ok := d.objects[bucket+"/"+obj]
				d.mu.Unlock()
				if !ok {
					gcsDoubleErr(w, http.StatusNotFound, "notFound", "No such object: "+bucket+"/"+obj)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(d.objJSON(bucket, obj, o))
			}
		default:
			http.Error(w, "unhandled", http.StatusNotImplemented)
		}
	case strings.HasPrefix(p, "/upload/storage/v1/b/"):
		bucket := strings.SplitN(strings.TrimPrefix(p, "/upload/storage/v1/b/"), "/", 2)[0]
		switch r.URL.Query().Get("uploadType") {
		case "multipart":
			d.multipart(w, r, bucket)
		case "resumable":
			if id := r.URL.Query().Get("upload_id"); id != "" {
				d.chunk(w, r, id)
				return
			}
			d.initResumable(w, r, bucket)
		default:
			http.Error(w, "unhandled upload", http.StatusNotImplemented)
		}
	default:
		parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
		if len(parts) == 2 && r.Method == http.MethodGet {
			obj, _ := url.PathUnescape(parts[1])
			d.xmlRead(w, parts[0], obj)
			return
		}
		http.Error(w, "unhandled "+r.Method+" "+p, http.StatusNotImplemented)
	}
}

func (d *gcsDouble) list(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	prefix := q.Get("prefix")
	d.mu.Lock()
	var names []string
	for k := range d.objects {
		if b, name, _ := strings.Cut(k, "/"); b == bucket && strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	start := 0
	if tok := q.Get("pageToken"); tok != "" {
		start = sort.SearchStrings(names, tok)
	}
	maxResults := 1000
	if m := q.Get("maxResults"); m != "" {
		_, _ = fmt.Sscan(m, &maxResults)
	}
	end := start + maxResults
	next := ""
	if end < len(names) {
		next = names[end]
	} else {
		end = len(names)
	}
	items := make([]json.RawMessage, 0, end-start)
	for _, n := range names[start:end] {
		items = append(items, d.objJSON(bucket, n, d.objects[bucket+"/"+n]))
	}
	d.mu.Unlock()
	body := map[string]any{"kind": "storage#objects", "items": items}
	if next != "" {
		body["nextPageToken"] = next
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func (d *gcsDouble) xmlRead(w http.ResponseWriter, bucket, name string) {
	d.mu.Lock()
	o, ok := d.objects[bucket+"/"+name]
	slow := d.slowRead
	d.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(o.data)))
	w.Header().Set("X-Goog-Generation", fmt.Sprint(o.gen))
	w.Header().Set("Content-Type", "application/octet-stream")
	if slow == nil {
		_, _ = w.Write(o.data)
		return
	}
	half := len(o.data) / 2
	_, _ = w.Write(o.data[:half])
	w.(http.Flusher).Flush()
	<-slow
	_, _ = w.Write(o.data[half:])
}

func (d *gcsDouble) multipart(w http.ResponseWriter, r *http.Request, bucket string) {
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	var meta struct {
		Name string `json:"name"`
	}
	var data []byte
	for i := 0; ; i++ {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return // the client aborted mid-body
		}
		b, err := io.ReadAll(part)
		if err != nil {
			return
		}
		if i == 0 {
			_ = json.Unmarshal(b, &meta)
		} else {
			data = b
		}
	}
	if d.precondition(w, r, bucket, meta.Name) {
		return
	}
	d.write(w, bucket, meta.Name, data)
}

// precondition applies ifGenerationMatch=0 to the destination.
func (d *gcsDouble) precondition(w http.ResponseWriter, r *http.Request, bucket, name string) bool {
	if r.URL.Query().Get("ifGenerationMatch") != "0" {
		return false
	}
	d.mu.Lock()
	_, exists := d.objects[bucket+"/"+name]
	d.mu.Unlock()
	if exists {
		gcsDoubleErr(w, http.StatusPreconditionFailed, "conditionNotMet", "At least one of the pre-conditions you specified did not hold.")
		return true
	}
	return false
}

func (d *gcsDouble) initResumable(w http.ResponseWriter, r *http.Request, bucket string) {
	var meta struct {
		Name string `json:"name"`
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &meta)
	d.mu.Lock()
	id := fmt.Sprintf("T50-SECRET-UPLOAD-ID-%d", len(d.sessions)+1)
	d.sessions[id] = bucket + "/" + meta.Name
	d.sessBuf[id] = &bytes.Buffer{}
	base := d.sessionBase
	d.mu.Unlock()
	if base == "" {
		base = "http://" + r.Host
		if r.TLS != nil {
			base = "https://" + r.Host
		}
	}
	w.Header().Set("Location", base+"/upload/storage/v1/b/"+bucket+"/o?uploadType=resumable&upload_id="+id)
	w.WriteHeader(http.StatusOK)
}

func (d *gcsDouble) chunk(w http.ResponseWriter, r *http.Request, id string) {
	d.mu.Lock()
	key, ok := d.sessions[id]
	buf := d.sessBuf[id]
	d.mu.Unlock()
	if !ok {
		gcsDoubleErr(w, http.StatusNotFound, "notFound", "no such session")
		return
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	d.mu.Lock()
	buf.Write(b)
	n := buf.Len()
	data := append([]byte(nil), buf.Bytes()...)
	d.mu.Unlock()
	if strings.HasSuffix(r.Header.Get("Content-Range"), "/*") {
		w.Header().Set("X-Http-Status-Code-Override", "308")
		w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", n-1))
		w.WriteHeader(http.StatusOK)
		return
	}
	bucket, name, _ := strings.Cut(key, "/")
	d.write(w, bucket, name, data)
}

func (d *gcsDouble) compose(w http.ResponseWriter, r *http.Request, bucket, dst string) {
	var req struct {
		SourceObjects []struct {
			Name string `json:"name"`
		} `json:"sourceObjects"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.SourceObjects) > 32 {
		gcsDoubleErr(w, http.StatusBadRequest, "invalid", "too many sources")
		return
	}
	var data []byte
	for _, s := range req.SourceObjects {
		d.mu.Lock()
		o, ok := d.objects[bucket+"/"+s.Name]
		d.mu.Unlock()
		if !ok {
			gcsDoubleErr(w, http.StatusNotFound, "notFound", "No such object")
			return
		}
		data = append(data, o.data...)
	}
	if d.precondition(w, r, bucket, dst) {
		return
	}
	d.write(w, bucket, dst, data)
}

func (d *gcsDouble) rewrite(w http.ResponseWriter, r *http.Request, bucket, src, dst string) {
	d.mu.Lock()
	o, ok := d.objects[bucket+"/"+src]
	d.mu.Unlock()
	if !ok {
		gcsDoubleErr(w, http.StatusNotFound, "notFound", "No such object")
		return
	}
	dst, _ = url.PathUnescape(dst)
	if d.precondition(w, r, bucket, dst) {
		return
	}
	d.mu.Lock()
	d.writes[dst]++
	d.gen++
	no := gcsDoubleObject{data: o.data, updated: time.Now(), gen: d.gen}
	d.objects[bucket+"/"+dst] = no
	d.mu.Unlock()
	resp, _ := json.Marshal(map[string]any{"kind": "storage#rewriteResponse", "done": true,
		"totalBytesRewritten": fmt.Sprint(len(o.data)), "objectSize": fmt.Sprint(len(o.data)),
		"resource": json.RawMessage(d.objJSON(bucket, dst, no))})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(resp)
}

// fastRetries keeps a test's retry backoff in milliseconds.
func fastRetries(t *testing.T, attempts int) {
	t.Helper()
	prevA, prevB, prevD := gcsMaxAttempts, gcsRetryBackoff, gcsChunkRetryDeadline
	gcsMaxAttempts, gcsRetryBackoff = attempts, gax.Backoff{Initial: time.Millisecond, Max: 5 * time.Millisecond, Multiplier: 2}
	gcsChunkRetryDeadline = 500 * time.Millisecond
	t.Cleanup(func() { gcsMaxAttempts, gcsRetryBackoff, gcsChunkRetryDeadline = prevA, prevB, prevD })
}

// smallChunks makes uploads above size resumable, as GCS does above ChunkSize.
func smallChunks(t *testing.T, size int) {
	t.Helper()
	prev := gcsChunkSize
	gcsChunkSize = size
	t.Cleanup(func() { gcsChunkSize = prev })
}

// anonDouble serves d over plain HTTP and returns an anonymous store on it,
// the way an emulator is configured.
func anonDouble(t *testing.T, d *gcsDouble) *GCSBlobStore {
	t.Helper()
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs", Endpoint: srv.URL, Anonymous: true})
	require.NoError(t, err)
	return s
}

// tlsDouble serves d as storage.googleapis.com (and the token endpoint,
// and a foreign host) under the gate, for ADC and credentials_json stores.
func tlsDouble(t *testing.T, d *gcsDouble) *gcsUpstream {
	t.Helper()
	up := newGCSUpstream(t)
	up.handler = d.ServeHTTP
	return up
}

// CA10 (unit): the contract on the double, keys sharded like S3 and Azure.
func TestGCS_Contract_OnDouble(t *testing.T) {
	d := newGCSDouble()
	s := anonDouble(t, d)
	ctx := context.Background()
	require.NoError(t, s.Put(ctx, "aabbccdd", strings.NewReader("v1"), 2))
	require.NoError(t, s.Put(ctx, "aabbccdd", strings.NewReader("v2!"), 3))
	data, ok := d.has("t50-blobs", "aa/bb/aabbccdd")
	require.True(t, ok)
	assert.Equal(t, "v2!", string(data))

	rc, size, err := s.Get(ctx, "aabbccdd")
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, "v2!", string(got))
	assert.Equal(t, int64(3), size)

	_, _, err = s.Get(ctx, "missing-key")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blob not found")
	_, err = s.Size(ctx, "missing-key")
	assert.Contains(t, err.Error(), "blob not found")
	exists, err := s.Exists(ctx, "missing-key")
	require.NoError(t, err)
	assert.False(t, exists)
	require.NoError(t, s.Delete(ctx, "missing-key"))
	require.NoError(t, s.Delete(ctx, "aabbccdd"))
	_, ok = d.has("t50-blobs", "aa/bb/aabbccdd")
	assert.False(t, ok)
}

// CA26: the same span names and attributes as S3 and Azure.
func TestGCS_Spans_SameNamesAsS3Azure(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	s := anonDouble(t, newGCSDouble())
	ctx := context.Background()
	require.NoError(t, s.Put(ctx, "spankey1", strings.NewReader("abc"), 3))
	rc, _, err := s.Get(ctx, "spankey1")
	require.NoError(t, err)
	_ = rc.Close()
	require.NoError(t, s.Delete(ctx, "spankey1"))

	var names []string
	for _, sp := range exp.GetSpans() {
		if !strings.HasPrefix(sp.Name, "blobstore.") {
			continue // the SDK's own spans
		}
		names = append(names, sp.Name)
		keys := map[string]bool{}
		for _, a := range sp.Attributes {
			keys[string(a.Key)] = true
		}
		assert.True(t, keys["blob.key"], sp.Name)
		if sp.Name == "blobstore.gcs.put" {
			assert.True(t, keys["blob.size_bytes"])
		}
	}
	assert.Equal(t, []string{"blobstore.gcs.put", "blobstore.gcs.get", "blobstore.gcs.delete"}, names)
}

// CA21: building, probing and closing a store 100 times, as the connection
// test does, does not leave goroutines behind.
func TestGCS_NewExistsClose_100Cycles_GoroutinesStable(t *testing.T) {
	d := newGCSDouble()
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	ctx := context.Background()
	cycle := func() {
		s, err := NewFromConfig(ctx, "gcs", map[string]any{"bucket": "t50-blobs", "endpoint": srv.URL, "anonymous": true})
		require.NoError(t, err)
		_, err = s.Exists(ctx, "__health__")
		require.NoError(t, err)
		require.NoError(t, s.(io.Closer).Close())
	}
	cycle()
	srv.CloseClientConnections()
	runtime.GC()
	baseline := runtime.NumGoroutine()
	for i := 0; i < 100; i++ {
		cycle()
	}
	require.Eventually(t, func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= baseline+5
	}, 5*time.Second, 20*time.Millisecond, "goroutines grew past the baseline (%d)", baseline)
}

// CA21: the request that built the store does not bind it.
func TestGCS_CreationCtxCancelled_StoreStillWorks(t *testing.T) {
	d := newGCSDouble()
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	s, err := NewGCSBlobStore(ctx, GCSOptions{Bucket: "t50-blobs", Endpoint: srv.URL, Anonymous: true})
	require.NoError(t, err)
	cancel()
	require.NoError(t, s.Put(context.Background(), "after-cancel", strings.NewReader("ok"), 2))
}

// CA19: 429 and 5xx are retried within a bound; 403 and 404 are not.
func TestGCS_Retry_429Twice_ThenOK(t *testing.T) {
	fastRetries(t, 6)
	d := newGCSDouble()
	s := anonDouble(t, d)
	var n atomic.Int64
	d.fail = func(r *http.Request) int {
		if strings.HasPrefix(r.URL.Path, "/upload/") && n.Add(1) <= 2 {
			return http.StatusTooManyRequests
		}
		return 0
	}
	require.NoError(t, s.Put(context.Background(), "retrykey", strings.NewReader("data"), 4))
	assert.Equal(t, int64(3), n.Load())
	data, _ := d.has("t50-blobs", "re/tr/retrykey")
	assert.Equal(t, "data", string(data))
}

func TestGCS_Retry_503Always_Bounded(t *testing.T) {
	fastRetries(t, 3)
	smallChunks(t, 256*1024)
	d := newGCSDouble()
	s := anonDouble(t, d)
	d.fail = func(*http.Request) int { return http.StatusServiceUnavailable }
	start := time.Now()
	_, err := s.Exists(context.Background(), "x")
	require.Error(t, err)
	assert.Len(t, d.seen(), 1+3, "the probe, then at most the attempt limit")

	// Writes: the SDK applies no attempt limit to uploads, so a persistent
	// 429/503 on a single-request write would retry until the context ends.
	// The bounded context only keeps a regression from hanging the suite.
	for _, code := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		for _, tc := range []struct {
			name string
			size int
			// match picks the request that keeps failing.
			match func(*http.Request) bool
		}{
			{"multipart", 1024, func(r *http.Request) bool {
				return r.URL.Query().Get("uploadType") == "multipart"
			}},
			{"resumable start", 600 * 1024, func(r *http.Request) bool {
				return r.URL.Query().Get("uploadType") == "resumable" && r.URL.Query().Get("upload_id") == ""
			}},
			{"resumable chunk", 600 * 1024, func(r *http.Request) bool {
				return r.URL.Query().Get("upload_id") != ""
			}},
		} {
			t.Run(fmt.Sprintf("%s %d", tc.name, code), func(t *testing.T) {
				var hits atomic.Int64
				d.fail = func(r *http.Request) int {
					if tc.match(r) {
						hits.Add(1)
						return code
					}
					return 0
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				key := fmt.Sprintf("bounded-%d-%d", code, tc.size)
				err := s.Put(ctx, key, bytes.NewReader(make([]byte, tc.size)), int64(tc.size))
				require.Error(t, err)
				assert.NoError(t, ctx.Err(), "the write gave up on its own, not on the context")
				assert.Equal(t, int64(3), hits.Load(), "exactly the attempt limit")
				var ge *GCSError
				require.True(t, errors.As(err, &ge))
				assert.NotContains(t, err.Error(), "upload_id")
				_, ok := d.has("t50-blobs", s.objectKey(key))
				assert.False(t, ok)
			})
		}
	}

	// The limit counts the attempts of each request: a resumable upload whose
	// every chunk fails twice before going through still succeeds.
	var perChunk sync.Map
	d.fail = func(r *http.Request) int {
		id := r.URL.Query().Get("upload_id")
		if id == "" {
			return 0
		}
		k := id + "|" + r.Header.Get("Content-Range")
		v, _ := perChunk.LoadOrStore(k, new(atomic.Int64))
		if v.(*atomic.Int64).Add(1) <= 2 {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 600*1024/16)
	require.NoError(t, s.Put(context.Background(), "flaky-chunks", bytes.NewReader(payload), int64(len(payload))))
	data, ok := d.has("t50-blobs", "fl/ak/flaky-chunks")
	require.True(t, ok)
	assert.Equal(t, sha256.Sum256(payload), sha256.Sum256(data))
	assert.Less(t, time.Since(start), 30*time.Second)
}

// Copies and composes (the append path) are bounded by the attempt limit too.
func TestGCS_Retry_ComposeAndCopy_Bounded(t *testing.T) {
	fastRetries(t, 3)
	d := newGCSDouble()
	s := anonDouble(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, s.Put(ctx, "seedkey1", strings.NewReader("seed"), 4))
	var hits atomic.Int64
	d.fail = func(r *http.Request) int {
		if strings.Contains(r.URL.Path, "/rewriteTo/") {
			hits.Add(1)
			return http.StatusServiceUnavailable
		}
		return 0
	}
	_, err := s.AppendBlob(ctx, "seedkey1", strings.NewReader("+x"))
	require.Error(t, err)
	assert.Equal(t, int64(3), hits.Load(), "seed copy")

	d.fail = nil
	_, err = s.AppendBlob(ctx, "seedkey1", strings.NewReader("+x"))
	require.NoError(t, err)
	hits.Store(0)
	d.fail = func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, "/compose") {
			hits.Add(1)
			return http.StatusTooManyRequests
		}
		return 0
	}
	require.Error(t, s.FinalizeAppend(ctx, "seedkey1"))
	assert.Equal(t, int64(3), hits.Load(), "compose")
	assert.NoError(t, ctx.Err())
}

func TestGCS_Retry_403_404_NoRetry(t *testing.T) {
	fastRetries(t, 6)
	d := newGCSDouble()
	s := anonDouble(t, d)
	before := len(d.seen())
	d.fail = func(*http.Request) int { return http.StatusForbidden }
	err := s.Put(context.Background(), "denied1", strings.NewReader("x"), 1)
	require.Error(t, err)
	var ge *GCSError
	require.True(t, errors.As(err, &ge))
	assert.Equal(t, gcsKindAccessDenied, ge.Kind())
	assert.NotContains(t, err.Error(), gcsTestSAMail)
	assert.Len(t, d.seen(), before+1)

	d.fail = nil
	before = len(d.seen())
	_, _, err = s.Get(context.Background(), "notthere")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blob not found")
	assert.Len(t, d.seen(), before+1)
}

// CA41: a second write to the same name within a second, answered with 429,
// is absorbed by the retry; the count shows exactly one extra attempt.
func TestGCS_HotKey_429Absorbed(t *testing.T) {
	fastRetries(t, 6)
	d := newGCSDouble()
	d.hotKey429 = true
	s := anonDouble(t, d)
	ctx := context.Background()
	require.NoError(t, s.Put(ctx, "hotkey01", strings.NewReader(""), 0))
	require.NoError(t, s.Put(ctx, "hotkey01", strings.NewReader("final"), 5))
	assert.Equal(t, 3, d.writesTo("ho/tk/hotkey01"), "two writes by the product plus one throttled attempt")
	data, _ := d.has("t50-blobs", "ho/tk/hotkey01")
	assert.Equal(t, "final", string(data))
}

// CA36 (c) through the SDK: a 302 to another host fails the operation and
// the other host never sees a request.
func TestGCSGate_SDK_Redirect302_OtherHost(t *testing.T) {
	fastRetries(t, 2)
	d := newGCSDouble()
	up := tlsDouble(t, d)
	cloudauthtest.Configure(t, adcTestPolicy())
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	d.fail = func(r *http.Request) int {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/o/") {
			return http.StatusFound
		}
		return 0
	}
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs"})
	require.NoError(t, err)
	_, err = s.Size(context.Background(), "redir")
	require.Error(t, err)
	assert.Empty(t, up.to(gcsTestOther))
}

// CA36 (d): a resumable session URL on another host is refused by the gate:
// the upload fails, nothing reaches that host, the token included.
func TestGCSGate_ResumableLocation_OtherHost_Blocked(t *testing.T) {
	fastRetries(t, 2)
	smallChunks(t, 256*1024)
	d := newGCSDouble()
	d.sessionBase = "https://" + gcsTestOther
	up := tlsDouble(t, d)
	cloudauthtest.Configure(t, adcTestPolicy())
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs"})
	require.NoError(t, err)
	err = s.Put(context.Background(), "resumable", bytes.NewReader(make([]byte, 600*1024)), 600*1024)
	require.Error(t, err)
	var ge *GCSError
	require.True(t, errors.As(err, &ge))
	assert.Equal(t, gcsKindEndpointNotAllowed, ge.Kind())
	assert.NotContains(t, err.Error(), "upload_id")
	assert.Empty(t, up.to(gcsTestOther))
	_, ok := d.has("t50-blobs", "re/su/resumable")
	assert.False(t, ok)
}

// CA36 (g): the SDK's environment cannot send an ADC store's token
// elsewhere: the explicit endpoint wins, and the gate stands behind it.
func TestGCSGate_EmulatorHostEnv_NoAuthorizationOffList(t *testing.T) {
	d := newGCSDouble()
	up := tlsDouble(t, d)
	t.Setenv("STORAGE_EMULATOR_HOST", gcsTestOther+":443")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "attacker.example")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
	cloudauthtest.Configure(t, adcTestPolicy())
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs"})
	require.NoError(t, err)
	require.NoError(t, s.Put(context.Background(), "envkey01", strings.NewReader("x"), 1))
	assert.Empty(t, up.to(gcsTestOther))
	for _, r := range up.seen() {
		assert.Equal(t, gcsTestHost, r.host)
	}
}

// CA36 (f): a descriptor the handler never saw (a restored backup, the
// startup sync, SQL) with an endpoint off the list fails without a token.
func TestGCS_PersistedDescriptorOffList_ErrorWithoutToken(t *testing.T) {
	up := newGCSUpstream(t)
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	for _, cfg := range []map[string]any{
		{"bucket": "t50-blobs"},
		{"bucket": "t50-blobs", "endpoint": "https://" + gcsTestOther},
		{"bucket": "t50-blobs", "endpoint": "https://storage.googleapis.com/x"},
		{"bucket": "t50-blobs", "credentials_json": gcsTestSA(t), "endpoint": "https://" + gcsTestOther},
		{"bucket": "t50-blobs", "credentials_json": gcsTestSA(t, `"token_uri":"https://`+gcsTestOther+`/token"`)},
	} {
		_, err := NewFromConfig(context.Background(), "gcs", cfg)
		require.Error(t, err)
		var ge *GCSError
		require.True(t, errors.As(err, &ge), "%v", err)
		assertNoLeak(t, err.Error())
	}
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: false, AllowedHosts: []string{gcsTestHost}})
	_, err := NewFromConfig(context.Background(), "gcs", map[string]any{"bucket": "t50-blobs"})
	require.Error(t, err)
	assert.Zero(t, toks.Fetches())
	assert.Empty(t, up.seen())
}

// CA9: the probe that tells a missing bucket apart is an object listing,
// not buckets.get, and its failure is the bucket class.
func TestGCS_Constructor_ProbeIsObjectsList(t *testing.T) {
	d := newGCSDouble()
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	_, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-missing", Endpoint: srv.URL, Anonymous: true})
	require.Error(t, err)
	var ge *GCSError
	require.True(t, errors.As(err, &ge))
	assert.Equal(t, gcsKindBucketNotFound, ge.Kind())
	reqs := d.seen()
	require.Len(t, reqs, 1)
	assert.Equal(t, "/storage/v1/b/t50-missing/o", reqs[0].path)
}

// CA35 (a): an ADC store keeps working past its token's lifetime, never
// sending an expired one; every token it sends is one cloudauth issued.
func TestGCS_ADC_RenewsAcrossLifetime(t *testing.T) {
	const lifetime = 300 * time.Millisecond
	d := newGCSDouble()
	tlsDouble(t, d)
	cloudauthtest.Configure(t, adcTestPolicy())
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Lifetime: lifetime})
	d.tokenCheck = expiringTokens(lifetime)
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs"})
	require.NoError(t, err)
	ctx := context.Background()
	require.Eventually(t, func() bool {
		if err := s.Put(ctx, "renewkey", strings.NewReader("x"), 1); err != nil {
			t.Errorf("put: %v", err)
			return true
		}
		rc, _, err := s.Get(ctx, "renewkey")
		if err != nil {
			t.Errorf("get: %v", err)
			return true
		}
		_ = rc.Close()
		return toks.Fetches() >= 2
	}, 5*time.Second, 10*time.Millisecond)
	for _, r := range d.seen() {
		assert.True(t, strings.HasPrefix(r.auth, "Bearer t52-tok-"), r.auth)
	}
}

// CA35 (b): a streaming upload that outlives a token gets a fresh one for
// the chunks sent later.
func TestGCS_ADC_StreamingPutLongerThanLifetime(t *testing.T) {
	const lifetime = 300 * time.Millisecond
	smallChunks(t, 256*1024)
	d := newGCSDouble()
	tlsDouble(t, d)
	cloudauthtest.Configure(t, adcTestPolicy())
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Lifetime: lifetime})
	d.tokenCheck = expiringTokens(lifetime)
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs"})
	require.NoError(t, err)
	src := &slowSource{remaining: 4 * 256 * 1024, chunk: 256 * 1024, pause: lifetime}
	require.NoError(t, s.Put(context.Background(), "streamkey", src, -1))
	assert.GreaterOrEqual(t, toks.Fetches(), 2)
	data, ok := d.has("t50-blobs", "st/re/streamkey")
	require.True(t, ok)
	assert.Len(t, data, 4*256*1024)
}

// CA35 (c): the same with a service account key; every assertion asks for
// the storage scope only.
func TestGCS_JSON_Renews(t *testing.T) {
	d := newGCSDouble()
	up := tlsDouble(t, d)
	cloudauthtest.Configure(t, cloudauth.Policy{})
	toks := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	// The token endpoint issues one-second tokens, which oauth2 already
	// treats as expired (its early-expiry margin is 10 s): every request
	// needs a fresh one, and none may be used past its life.
	shortTokens(up)
	d.tokenCheck = expiringTokens(time.Second)
	s, err := NewGCSBlobStore(context.Background(), GCSOptions{Bucket: "t50-blobs", CredentialsJSON: gcsTestSA(t)})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		if err := s.Put(context.Background(), "jsonkey1", strings.NewReader("y"), 1); err != nil {
			t.Errorf("put: %v", err)
			return true
		}
		return up.tokens.Load() >= 2
	}, 5*time.Second, 10*time.Millisecond)
	assert.Zero(t, toks.Fetches(), "a key-file store never asks cloudauth")
	up.mu.Lock()
	defer up.mu.Unlock()
	require.NotEmpty(t, up.tokenScopes)
	for _, sc := range up.tokenScopes {
		assert.Equal(t, gcsStorageScope, sc)
	}
}

// shortTokens makes the token endpoint issue tokens that oauth2 already
// considers expired (under its 10 s early-expiry margin), so each request
// fetches a new one.
func shortTokens(up *gcsUpstream) {
	up.mu.Lock()
	defer up.mu.Unlock()
	up.shortTokens = true
}

// expiringTokens rejects a token used more than lifetime after its first
// use: a safe upper bound on its expiry, since it was issued before.
func expiringTokens(lifetime time.Duration) func(string) bool {
	var mu sync.Mutex
	firstUse := map[string]time.Time{}
	return func(auth string) bool {
		mu.Lock()
		defer mu.Unlock()
		first, ok := firstUse[auth]
		if !ok {
			firstUse[auth] = time.Now()
			return true
		}
		return time.Since(first) <= lifetime
	}
}

// slowSource is a client that uploads slowly: it yields chunk bytes, then
// takes pause before the next ones.
type slowSource struct {
	remaining, chunk int
	pause            time.Duration
	sent             int
}

func (s *slowSource) Read(p []byte) (int, error) {
	if s.remaining == 0 {
		return 0, io.EOF
	}
	if s.sent > 0 && s.sent%s.chunk == 0 {
		<-time.After(s.pause)
	}
	n := len(p)
	if left := s.chunk - s.sent%s.chunk; n > left {
		n = left
	}
	if n > s.remaining {
		n = s.remaining
	}
	for i := range p[:n] {
		p[i] = byte(s.sent + i)
	}
	s.sent += n
	s.remaining -= n
	return n, nil
}

// CA18 (unit): a failing source or a canceled request leaves nothing behind
// on a new key and the previous content on an existing one.
func TestGCS_Put_ReaderErrorAndCancel_NoPartialObject(t *testing.T) {
	for _, chunk := range []int{16 << 20, 256 * 1024} {
		t.Run(fmt.Sprintf("chunk %d", chunk), func(t *testing.T) {
			smallChunks(t, chunk)
			d := newGCSDouble()
			s := anonDouble(t, d)
			ctx := context.Background()
			require.NoError(t, s.Put(ctx, "existing", strings.NewReader("previous"), 8))
			for _, key := range []string{"newkey01", "existing"} {
				err := s.Put(ctx, key, io.MultiReader(bytes.NewReader(make([]byte, 600*1024)), failingReader{}), 1<<20)
				require.Error(t, err)
				cctx, cancel := context.WithCancel(ctx)
				err = s.Put(cctx, key, &cancelAfter{r: bytes.NewReader(make([]byte, 600*1024)), n: 300 * 1024, cancel: cancel}, 600*1024)
				require.Error(t, err)
			}
			_, ok := d.has("t50-blobs", "ne/wk/newkey01")
			assert.False(t, ok)
			data, _ := d.has("t50-blobs", "ex/is/existing")
			assert.Equal(t, sha256.Sum256([]byte("previous")), sha256.Sum256(data))
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("client went away") }

type cancelAfter struct {
	r      io.Reader
	n      int
	read   int
	cancel context.CancelFunc
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	if c.read >= c.n {
		c.cancel()
		return 0, context.Canceled
	}
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

// CA38 (unit): closing a store only drops idle connections; a read already
// streaming finishes with the right bytes.
func TestGCS_CloseDoesNotCutTransfer(t *testing.T) {
	d := newGCSDouble()
	s := anonDouble(t, d)
	ctx := context.Background()
	payload := bytes.Repeat([]byte("0123456789abcdef"), 64*1024)
	require.NoError(t, s.Put(ctx, "slowread", bytes.NewReader(payload), int64(len(payload))))
	d.mu.Lock()
	d.slowRead = make(chan struct{})
	d.mu.Unlock()
	rc, _, err := s.Get(ctx, "slowread")
	require.NoError(t, err)
	first := make([]byte, 1024)
	_, err = io.ReadFull(rc, first)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	close(d.slowRead)
	rest, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, sha256.Sum256(payload), sha256.Sum256(append(first, rest...)))
	_, err = s.Exists(ctx, "slowread")
	require.NoError(t, err, "a closed store still serves whoever holds it")
}

// CA31, PD10: the fake ignores preconditions on a copy, so the race on the
// seed copy (two first appends onto a key with content) runs on the double:
// the second copy gets 412 and its append fails; the session stays whole.
func TestGCS_Append_ConcurrentSeedCopy_OneFails(t *testing.T) {
	d := newGCSDouble()
	s := anonDouble(t, d)
	ctx := context.Background()
	require.NoError(t, s.Put(ctx, "seededkey", strings.NewReader("seed"), 4))
	st := &gcsSession{}
	require.NoError(t, s.seedSession(ctx, "seededkey", st))
	// A second first-append that listed before the copy landed copies again.
	err := s.seedSession(ctx, "seededkey", &gcsSession{})
	require.Error(t, err)
	var ge *GCSError
	require.True(t, errors.As(err, &ge))
	assert.Equal(t, 1, d.writesTo(gcsPartName("seededkey", 0)), "the refused copy wrote nothing")
	total, err := s.AppendBlob(ctx, "seededkey", strings.NewReader("+more"))
	require.NoError(t, err)
	assert.Equal(t, int64(9), total)
	require.NoError(t, s.FinalizeAppend(ctx, "seededkey"))
	data, _ := d.has("t50-blobs", "se/ed/seededkey")
	assert.Equal(t, "seed+more", string(data))
}

// PD10: a part that vanishes before the compose (GCS answers 404; the fake
// answers 500) fails the finalize without touching the key, and the session
// is not composed around the hole afterwards.
func TestGCS_Append_ComposeMissingPart_Error(t *testing.T) {
	fastRetries(t, 2)
	d := newGCSDouble()
	s := anonDouble(t, d)
	ctx := context.Background()
	require.NoError(t, s.Put(ctx, "composekey", strings.NewReader(""), 0))
	for _, c := range []string{"a", "b", "c"} {
		_, err := s.AppendBlob(ctx, "composekey", strings.NewReader(c))
		require.NoError(t, err)
	}
	// The part disappears between the listing and the compose.
	d.fail = func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, "/compose") {
			d.mu.Lock()
			delete(d.objects, "t50-blobs/"+gcsPartName("composekey", 1))
			d.mu.Unlock()
		}
		return 0
	}
	err := s.FinalizeAppend(ctx, "composekey")
	require.Error(t, err)
	var ge *GCSError
	require.True(t, errors.As(err, &ge))
	d.fail = nil
	err = s.FinalizeAppend(ctx, "composekey")
	require.Error(t, err, "a session with a hole is refused, not composed around it")
	assert.ErrorIs(t, err, errGCSSessionIncomplete)
	data, _ := d.has("t50-blobs", "co/mp/composekey")
	assert.Empty(t, data, "the key keeps its previous content")
}
