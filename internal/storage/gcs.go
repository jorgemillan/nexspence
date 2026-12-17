package storage

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	gcs "cloud.google.com/go/storage"
	gax "github.com/googleapis/gax-go/v2"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
)

// GCSBlobStore stores blobs as objects in one Google Cloud Storage bucket,
// through the GCS JSON API (and its XML read path). Keys are sharded like
// the S3 and Azure backends: ab/cd/<key>. One blob store equals one bucket;
// Nexspence never creates, configures or deletes buckets.
//
// Authentication is one of three modes (see GCSMode): the server's
// Application Default Credentials through internal/cloudauth, the store's own
// service account key, or none for an emulator. The SDK never authenticates
// on its own: it gets an http.Client whose chain gates every request before
// any token is added (gcs_transport.go).
type GCSBlobStore struct {
	client     *gcs.Client
	bucket     *gcs.BucketHandle
	http       *gcsHTTPClient
	bucketName string
	// chunkSize and chunkRetryDeadline are copied at construction, so a
	// store's uploads behave the same for its whole life.
	chunkSize          int
	chunkRetryDeadline time.Duration
	maxAttempts        int
}

var (
	_ BlobStore           = (*GCSBlobStore)(nil)
	_ PrefixListableStore = (*GCSBlobStore)(nil)
	_ io.Closer           = (*GCSBlobStore)(nil)
)

// Retry and upload tuning. Package variables so tests can shorten them.
var (
	// gcsMaxAttempts bounds every retried call: without a limit the SDK
	// retries until the context ends.
	gcsMaxAttempts = 6
	// gcsRetryBackoff spaces those attempts.
	gcsRetryBackoff = gax.Backoff{Initial: 500 * time.Millisecond, Max: 8 * time.Second, Multiplier: 2}
	// gcsChunkSize is the upload buffer per Put (the SDK default). An
	// object larger than it goes up as a resumable upload, chunk by chunk;
	// a buffered chunk is what makes an upload retryable at all.
	gcsChunkSize = 16 * 1024 * 1024
	// gcsChunkRetryDeadline bounds the retries of one resumable chunk,
	// which the attempt limit does not cover.
	gcsChunkRetryDeadline = 30 * time.Second
	// gcsProbeTimeout bounds the constructor's bucket probe when the
	// caller's context has no earlier deadline.
	gcsProbeTimeout = 30 * time.Second
)

// GCSOptions configures a Google Cloud Storage blob store.
type GCSOptions struct {
	// Bucket must already exist.
	Bucket string
	// Endpoint is scheme://host[:port] of the service; empty means
	// https://storage.googleapis.com.
	Endpoint string
	// CredentialsJSON is a service account key. Empty means the server's
	// Application Default Credentials, unless Anonymous.
	CredentialsJSON string
	// Anonymous sends no credentials at all: emulators only, and only with
	// an Endpoint.
	Anonymous bool
}

func (o GCSOptions) config() map[string]any {
	cfg := map[string]any{gcsKeyBucket: o.Bucket}
	if o.Endpoint != "" {
		cfg[gcsKeyEndpoint] = o.Endpoint
	}
	if o.CredentialsJSON != "" {
		cfg[gcsKeyCredentialsJSON] = o.CredentialsJSON
	}
	if o.Anonymous {
		cfg[gcsKeyAnonymous] = true
	}
	return cfg
}

// newGCSFromDescriptor builds a store from a persisted config: whatever path
// the row took (the API, a restored backup, the startup sync, SQL), the
// security rules apply again here, before any token or request.
func newGCSFromDescriptor(ctx context.Context, cfg map[string]any) (BlobStore, error) {
	if err := ValidateGCSConfig(cfg, cloudauth.Current(), GCSValidateOptions{Persisted: true}); err != nil {
		return nil, gcsConfigFailure(err)
	}
	return NewGCSBlobStore(ctx, GCSOptions{
		Bucket:          strVal(cfg, gcsKeyBucket),
		Endpoint:        strVal(cfg, gcsKeyEndpoint),
		CredentialsJSON: strVal(cfg, gcsKeyCredentialsJSON),
		Anonymous:       boolVal(cfg, gcsKeyAnonymous),
	})
}

// gcsConfigFailure turns a refused persisted config into the error class an
// artifact client may see: the validator's message names config keys and is
// for the administrator only (TestConnection validates before building).
func gcsConfigFailure(err error) error {
	var ce *GCSConfigError
	kind := gcsKindRequest
	if errors.As(err, &ce) {
		switch {
		case ce.Key == gcsKeyEndpoint || strings.HasPrefix(ce.Key, "outbound."):
			kind = gcsKindEndpointNotAllowed
		case ce.Key == gcsKeyCredentialsJSON || ce.Key == gcsKeyAnonymous:
			kind = gcsKindCredentials
		case ce.Key == gcsKeyBucket:
			kind = gcsKindBucketNotFound
		}
	}
	logGCSDetail("open", kind, err)
	return &GCSError{kind: kind, op: "open", cause: err}
}

// NewGCSBlobStore creates a store and checks that the bucket exists and is
// reachable with one object listing (storage.objects.list, which a role
// limited to the bucket's objects grants, unlike buckets.get). A missing
// bucket, a refused permission and missing credentials fail here with
// distinct error classes. ctx bounds the probe only: the client outlives it.
func NewGCSBlobStore(ctx context.Context, opts GCSOptions) (*GCSBlobStore, error) {
	if err := ValidateGCSConfig(opts.config(), cloudauth.Current(), GCSValidateOptions{Persisted: true}); err != nil {
		return nil, gcsConfigFailure(err)
	}
	mode := GCSMode(opts.config())
	hc, err := newGCSHTTPClient(mode, opts.CredentialsJSON)
	if err != nil {
		return nil, gcsConfigFailure(err)
	}
	endpoint := strings.TrimRight(opts.Endpoint, "/")
	if endpoint == "" {
		endpoint = gcsPublicEndpoint
	}
	// WithHTTPClient takes precedence over every other client option; the
	// rest keep the SDK from looking for credentials, a host or a metrics
	// exporter in the environment, outside the chain.
	client, err := gcs.NewClient(context.WithoutCancel(ctx),
		option.WithHTTPClient(hc.client),
		option.WithoutAuthentication(),
		option.WithEndpoint(endpoint+"/storage/v1/"),
		gcs.WithDisabledClientMetrics(),
	)
	if err != nil {
		return nil, classifyGCSError("open", err)
	}
	client.SetRetry(
		gcs.WithPolicy(gcs.RetryAlways),
		gcs.WithMaxAttempts(gcsMaxAttempts),
		gcs.WithBackoff(gcsRetryBackoff),
	)
	s := &GCSBlobStore{
		client:             client,
		bucket:             client.Bucket(opts.Bucket),
		http:               hc,
		bucketName:         opts.Bucket,
		chunkSize:          gcsChunkSize,
		chunkRetryDeadline: gcsChunkRetryDeadline,
		maxAttempts:        gcsMaxAttempts,
	}
	if err := s.probe(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *GCSBlobStore) probe(ctx context.Context) error {
	pctx, cancel := context.WithTimeout(ctx, gcsProbeTimeout)
	defer cancel()
	it := s.bucket.Objects(pctx, &gcs.Query{Prefix: ""})
	it.PageInfo().MaxSize = 1
	if _, err := it.Next(); err != nil && !errors.Is(err, iterator.Done) {
		return classifyGCSError("probe", err)
	}
	return nil
}

// Close releases the store's idle connections. It does not cut a transfer
// in progress nor stop the store from working: an instance retired from the
// registry may still be in the hands of a GC pass, a migration or a long Get.
func (s *GCSBlobStore) Close() error {
	s.http.client.CloseIdleConnections()
	return nil
}

// objectKey shards the blob key exactly like the S3 and Azure backends.
func (s *GCSBlobStore) objectKey(key string) string {
	if len(key) >= 4 {
		return key[:2] + "/" + key[2:4] + "/" + key
	}
	return key
}

func (s *GCSBlobStore) object(key string) *gcs.ObjectHandle {
	return s.bucket.Object(s.objectKey(key))
}

// Put streams r into the object for key, overwriting it. Memory is bounded
// by one upload chunk. If r fails or ctx ends midway, the upload is aborted
// before the writer is closed — closing would commit what was sent — so the
// key keeps its previous content or stays absent.
func (s *GCSBlobStore) Put(ctx context.Context, key string, r io.Reader, declaredSize int64) (err error) {
	ctx, span := blobSpan(ctx, "blobstore.gcs.put", key, declaredSize)
	defer func() { finishSpan(span, err) }()
	return s.upload(ctx, s.object(key), r, "put")
}

// upload writes r to obj (with whatever preconditions obj carries).
func (s *GCSBlobStore) upload(ctx context.Context, obj *gcs.ObjectHandle, r io.Reader, op string) error {
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The client's attempt limit does not reach uploads: the SDK hands them
	// only a backoff and a retry predicate, so a persistent 429 or 5xx on a
	// single-request upload (or on starting a resumable one) would be
	// retried until ctx ends. The predicate carries the limit instead.
	w := obj.Retryer(gcs.WithErrorFunc(gcsAttemptLimit(s.maxAttempts))).NewWriter(wctx)
	w.ChunkSize = s.chunkSize
	w.ChunkRetryDeadline = s.chunkRetryDeadline
	if _, err := io.Copy(w, r); err != nil {
		cancel()
		_ = w.Close()
		return classifyGCSError(op, err)
	}
	if err := w.Close(); err != nil {
		return classifyGCSError(op, err)
	}
	return nil
}

// gcsAttemptLimit returns a retry predicate for one upload that retries what
// storage.ShouldRetry deems transient, up to maxAttempts attempts of the same
// request. The SDK consults it after every response of the upload, a success
// included (google.golang.org/api internal/gensupport: send.go sendAndRetry,
// resumable.go uploadChunkWithRetries); a success resets the count, so each
// request — the single upload, the start of a resumable one, each chunk —
// gets its own attempts.
func gcsAttemptLimit(maxAttempts int) func(error) bool {
	var mu sync.Mutex
	failures := 0
	return func(err error) bool {
		mu.Lock()
		defer mu.Unlock()
		if !gcs.ShouldRetry(err) {
			failures = 0
			return false
		}
		failures++
		return failures < maxAttempts
	}
}

// Get returns the stored bytes of key exactly: an object stored with
// Content-Encoding gzip is served compressed, never transcoded.
func (s *GCSBlobStore) Get(ctx context.Context, key string) (rc io.ReadCloser, size int64, err error) {
	ctx, span := blobSpan(ctx, "blobstore.gcs.get", key, -1)
	defer func() { finishSpan(span, err) }()
	rd, err := s.object(key).ReadCompressed(true).NewReader(ctx)
	if err != nil {
		if errors.Is(err, gcs.ErrObjectNotExist) {
			return nil, 0, fmt.Errorf("blob not found: %s", key)
		}
		return nil, 0, classifyGCSError("get", err)
	}
	return &gcsReader{rd: rd}, rd.Attrs.Size, nil
}

// gcsReader classifies a failure while the body streams.
type gcsReader struct{ rd *gcs.Reader }

func (r *gcsReader) Read(p []byte) (int, error) {
	n, err := r.rd.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = classifyGCSError("get", err)
	}
	return n, err
}

func (r *gcsReader) Close() error { return r.rd.Close() }

// Delete removes the object for key and any unfinished append session
// parts of it; a missing object is not an error.
func (s *GCSBlobStore) Delete(ctx context.Context, key string) (err error) {
	ctx, span := blobSpan(ctx, "blobstore.gcs.delete", key, -1)
	defer func() { finishSpan(span, err) }()
	if err := s.deleteSessionParts(ctx, key); err != nil {
		return err
	}
	if err := s.object(key).Delete(ctx); err != nil && !errors.Is(err, gcs.ErrObjectNotExist) {
		return classifyGCSError("delete", err)
	}
	return nil
}

// Exists reports whether an object is stored for key.
func (s *GCSBlobStore) Exists(ctx context.Context, key string) (bool, error) {
	_, err := s.object(key).Attrs(ctx)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, gcs.ErrObjectNotExist) {
		return false, nil
	}
	return false, classifyGCSError("exists", err)
}

// Size returns the stored byte size of the object for key.
func (s *GCSBlobStore) Size(ctx context.Context, key string) (int64, error) {
	attrs, err := s.object(key).Attrs(ctx)
	if err != nil {
		if errors.Is(err, gcs.ErrObjectNotExist) {
			return 0, fmt.Errorf("blob not found: %s", key)
		}
		return 0, classifyGCSError("size", err)
	}
	return attrs.Size, nil
}

// gcsAppendPrefix is the reserved root prefix of append session parts
// (gcs_append.go). Nothing else lives there: a blob key is always sharded
// under two short directories first.
const gcsAppendPrefix = "_append/"

// gcsSessionPrefix is where the parts of key's append session live. The
// session name is the key itself, base64url-encoded, so a listing can tell
// which key a stray part belongs to without any other state.
func gcsSessionPrefix(key string) string {
	return gcsAppendPrefix + base64.RawURLEncoding.EncodeToString([]byte(key)) + "/"
}

// gcsSessionKey returns the key an append part object belongs to.
func gcsSessionKey(objName string) (string, bool) {
	rest, ok := strings.CutPrefix(objName, gcsAppendPrefix)
	if !ok {
		return "", false
	}
	session, _, ok := strings.Cut(rest, "/")
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(session)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// listObjects walks every object under prefix, calling fn for each.
func (s *GCSBlobStore) listObjects(ctx context.Context, prefix, op string, fn func(*gcs.ObjectAttrs)) error {
	q := &gcs.Query{Prefix: prefix, Projection: gcs.ProjectionNoACL}
	if err := q.SetAttrSelection([]string{"Name", "Size", "Updated"}); err != nil {
		return classifyGCSError(op, err)
	}
	it := s.bucket.Objects(ctx, q)
	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return nil
		}
		if err != nil {
			return classifyGCSError(op, err)
		}
		fn(attrs)
	}
}

// deleteSessionParts removes the append parts of key, if any.
func (s *GCSBlobStore) deleteSessionParts(ctx context.Context, key string) error {
	var names []string
	if err := s.listObjects(ctx, gcsSessionPrefix(key), "delete", func(a *gcs.ObjectAttrs) {
		names = append(names, a.Name)
	}); err != nil {
		return err
	}
	for _, n := range names {
		if err := s.bucket.Object(n).Delete(ctx); err != nil && !errors.Is(err, gcs.ErrObjectNotExist) {
			return classifyGCSError("delete", err)
		}
	}
	return nil
}

// ListKeys returns every blob key. Append parts are not blobs and are left
// out — before the object name is turned into a key, so a part can never
// pass for a blob.
func (s *GCSBlobStore) ListKeys(ctx context.Context) ([]string, error) {
	var keys []string
	err := s.listObjects(ctx, "", "list", func(a *gcs.ObjectAttrs) {
		if strings.HasPrefix(a.Name, gcsAppendPrefix) {
			return
		}
		keys = append(keys, blobKeyFromObjectKey(a.Name))
	})
	return keys, err
}

// ListEntries returns every blob's key, size and last-modified time. An
// append session is not a blob, but GC must see it: a key with live parts
// reports the time of its latest part, so GC never ages out a session still
// being written, and parts whose key has no object yet (a session without
// its placeholder) show up as one entry of size 0 under that key, which GC
// collects through Delete once older than its grace period.
func (s *GCSBlobStore) ListEntries(ctx context.Context) ([]BlobEntry, error) {
	var entries []BlobEntry
	sessions := make(map[string]time.Time)
	err := s.listObjects(ctx, "", "list", func(a *gcs.ObjectAttrs) {
		if key, ok := gcsSessionKey(a.Name); ok {
			if a.Updated.After(sessions[key]) {
				sessions[key] = a.Updated
			}
			return
		}
		if strings.HasPrefix(a.Name, gcsAppendPrefix) {
			return
		}
		entries = append(entries, BlobEntry{Key: blobKeyFromObjectKey(a.Name), Size: a.Size, ModTime: a.Updated})
	})
	if err != nil {
		return entries, err
	}
	for i := range entries {
		if mt, ok := sessions[entries[i].Key]; ok {
			if mt.After(entries[i].ModTime) {
				entries[i].ModTime = mt
			}
			delete(sessions, entries[i].Key)
		}
	}
	for key, mt := range sessions {
		entries = append(entries, BlobEntry{Key: key, Size: 0, ModTime: mt})
	}
	return entries, nil
}

// ListEntriesWithPrefix implements PrefixListableStore with GCS's native
// prefix filter. objectKey shards every key the same way regardless of its
// length, so shard(prefix) is the right native prefix, as in the S3 and
// Azure backends. Append parts and sessions never appear here.
func (s *GCSBlobStore) ListEntriesWithPrefix(ctx context.Context, prefix string) ([]BlobEntry, error) {
	var entries []BlobEntry
	err := s.listObjects(ctx, s.objectKey(prefix), "list", func(a *gcs.ObjectAttrs) {
		if strings.HasPrefix(a.Name, gcsAppendPrefix) {
			return
		}
		entries = append(entries, BlobEntry{Key: blobKeyFromObjectKey(a.Name), Size: a.Size, ModTime: a.Updated})
	})
	return entries, err
}

// UsedBytes sums the size of every blob; append parts are not counted. It
// lists the whole bucket, like the S3 and Azure backends.
func (s *GCSBlobStore) UsedBytes(ctx context.Context) (int64, error) {
	var total int64
	err := s.listObjects(ctx, "", "list", func(a *gcs.ObjectAttrs) {
		if !strings.HasPrefix(a.Name, gcsAppendPrefix) {
			total += a.Size
		}
	})
	return total, err
}
