//go:build integration

package storage_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ory/dockertest/v3"
	"github.com/ory/dockertest/v3/docker"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// ── fake-gcs-server container (shared across the gcs integration tests) ────

const (
	// fake-gcs-server 1.56.1, pinned by its multi-arch index digest (T0b).
	fakeGCSRepo   = "fsouza/fake-gcs-server"
	fakeGCSDigest = "sha256:797ce226d62f947c009dc40246b30cfb456b8473d8241407f9d6f2c04e4d69ef"
	fakeGCSTag    = "1.56.1@" + fakeGCSDigest
)

type fakeGCS struct {
	endpoint string
}

var (
	fakeOnce sync.Map // backend → *sync.Once
	fakes    sync.Map // backend → *fakeGCS
	fakeErrs sync.Map // backend → error
)

// gcsFake returns a fake-gcs-server for backend ("memory" or "filesystem"),
// started once per test binary on a random port.
func gcsFake(t *testing.T, backend string) *fakeGCS {
	t.Helper()
	once, _ := fakeOnce.LoadOrStore(backend, &sync.Once{})
	once.(*sync.Once).Do(func() {
		f, err := startFakeGCS(backend)
		if err != nil {
			fakeErrs.Store(backend, err)
			return
		}
		fakes.Store(backend, f)
	})
	if err, ok := fakeErrs.Load(backend); ok {
		t.Fatalf("gcs integration: start fake-gcs-server: %v", err)
	}
	f, _ := fakes.Load(backend)
	return f.(*fakeGCS)
}

func startFakeGCS(backend string) (*fakeGCS, error) {
	pool, err := dockertest.NewPool("")
	if err != nil {
		return nil, fmt.Errorf("connect to docker: %w", err)
	}
	if err := pool.Client.Ping(); err != nil {
		return nil, fmt.Errorf("docker ping: %w", err)
	}
	ref := fakeGCSRepo + ":" + fakeGCSTag
	if _, err := pool.Client.InspectImage(ref); err != nil {
		// dockertest cannot pull "repo:tag@digest"; pull by digest first.
		if err := pool.Client.PullImage(docker.PullImageOptions{Repository: fakeGCSRepo, Tag: fakeGCSDigest}, docker.AuthConfiguration{}); err != nil {
			return nil, fmt.Errorf("pull %s: %w", ref, err)
		}
	}
	res, err := pool.RunWithOptions(&dockertest.RunOptions{
		Repository: fakeGCSRepo,
		Tag:        fakeGCSTag,
		// The XML read path routes by Host: public-host must be the host
		// the store dials.
		Cmd: []string{"-scheme", "http", "-backend", backend, "-public-host", "127.0.0.1"},
	}, func(c *docker.HostConfig) {
		c.AutoRemove = true
		c.RestartPolicy = docker.RestartPolicy{Name: "no"}
	})
	if err != nil {
		return nil, fmt.Errorf("start fake-gcs-server: %w", err)
	}
	_ = res.Expire(900)
	f := &fakeGCS{endpoint: "http://127.0.0.1:" + res.GetPort("4443/tcp")}
	pool.MaxWait = 60 * time.Second
	if err := pool.Retry(func() error {
		resp, err := http.Get(f.endpoint + "/_internal/healthcheck")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("healthcheck %d", resp.StatusCode)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("fake-gcs-server ready check: %w", err)
	}
	return f, nil
}

// newBucket creates a fresh bucket on the fake and returns its name.
func (f *fakeGCS) newBucket(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	_, err := rand.Read(b)
	require.NoError(t, err)
	name := "t50-" + hex.EncodeToString(b)
	body, _ := json.Marshal(map[string]string{"name": name})
	resp, err := http.Post(f.endpoint+"/storage/v1/b?project=t50", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return name
}

// rawNames lists every object name in bucket, straight from the API.
func (f *fakeGCS) rawNames(t *testing.T, bucket string) []string {
	t.Helper()
	var names []string
	token := ""
	for {
		u := f.endpoint + "/storage/v1/b/" + bucket + "/o?maxResults=1000"
		if token != "" {
			u += "&pageToken=" + url.QueryEscape(token)
		}
		resp, err := http.Get(u)
		require.NoError(t, err)
		var page struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"items"`
			NextPageToken string `json:"nextPageToken"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&page))
		_ = resp.Body.Close()
		for _, it := range page.Items {
			names = append(names, it.Name)
		}
		if page.NextPageToken == "" {
			sort.Strings(names)
			return names
		}
		token = page.NextPageToken
	}
}

func (f *fakeGCS) store(t *testing.T, bucket string) *storage.GCSBlobStore {
	t.Helper()
	s, err := storage.NewGCSBlobStore(context.Background(), storage.GCSOptions{Bucket: bucket, Endpoint: f.endpoint, Anonymous: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func randomKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// ── the BlobStore contract, run against GCS and MinIO alike ─────────────────

// blobStoreContract exercises what every backend promises (CA10). raw, when
// set, lists the backend's object names to check the ab/cd/<key> layout.
func blobStoreContract(t *testing.T, bs storage.BlobStore, raw func() []string) {
	ctx := context.Background()
	key := randomKey(t)

	require.NoError(t, bs.Put(ctx, key, strings.NewReader("first"), 5))
	require.NoError(t, bs.Put(ctx, key, strings.NewReader("second!"), 7), "Put overwrites")
	rc, size, err := bs.Get(ctx, key)
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, "second!", string(got))
	assert.Equal(t, int64(7), size)

	sz, err := bs.Size(ctx, key)
	require.NoError(t, err)
	assert.Equal(t, int64(7), sz)
	ok, err := bs.Exists(ctx, key)
	require.NoError(t, err)
	assert.True(t, ok)

	missing := randomKey(t)
	_, _, err = bs.Get(ctx, missing)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blob not found")
	_, err = bs.Size(ctx, missing)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blob not found")
	ok, err = bs.Exists(ctx, missing)
	require.NoError(t, err)
	assert.False(t, ok)
	require.NoError(t, bs.Delete(ctx, missing), "deleting a missing blob is not an error")

	// A gzip tarball goes in and comes out byte for byte.
	tgz := make([]byte, 64*1024)
	_, err = rand.Read(tgz)
	require.NoError(t, err)
	tgz[0], tgz[1] = 0x1f, 0x8b
	tgzKey := randomKey(t)
	require.NoError(t, bs.Put(ctx, tgzKey, bytes.NewReader(tgz), int64(len(tgz))))
	rc, size, err = bs.Get(ctx, tgzKey)
	require.NoError(t, err)
	back, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, sha256.Sum256(tgz), sha256.Sum256(back))
	assert.Equal(t, int64(len(tgz)), size)

	backupKey := "backups/" + randomKey(t) + ".tar.gz"
	require.NoError(t, bs.Put(ctx, backupKey, strings.NewReader("backup"), 6))

	entries, err := bs.ListEntries(ctx)
	require.NoError(t, err)
	byKey := map[string]storage.BlobEntry{}
	for _, e := range entries {
		byKey[e.Key] = e
	}
	require.Contains(t, byKey, key)
	assert.Equal(t, int64(7), byKey[key].Size)
	assert.WithinDuration(t, time.Now(), byKey[key].ModTime, 10*time.Minute)
	require.Contains(t, byKey, backupKey)

	pl, ok := bs.(storage.PrefixListableStore)
	require.True(t, ok)
	backups, err := pl.ListEntriesWithPrefix(ctx, "backups/")
	require.NoError(t, err)
	var backupKeys []string
	for _, e := range backups {
		backupKeys = append(backupKeys, e.Key)
	}
	assert.Contains(t, backupKeys, backupKey)
	assert.NotContains(t, backupKeys, key)

	keys, err := bs.ListKeys(ctx)
	require.NoError(t, err)
	assert.Contains(t, keys, key)
	assert.Contains(t, keys, tgzKey)

	used, err := bs.UsedBytes(ctx)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, used, int64(7+len(tgz)+6))

	if raw != nil {
		names := raw()
		assert.Contains(t, names, key[:2]+"/"+key[2:4]+"/"+key)
		assert.Contains(t, names, "ba/ck/"+backupKey)
	}

	require.NoError(t, bs.Delete(ctx, key))
	ok, err = bs.Exists(ctx, key)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestGCS_Contract_FakeGCS(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	blobStoreContract(t, f.store(t, bucket), func() []string { return f.rawNames(t, bucket) })
}

func TestGCS_Contract_MinIO(t *testing.T) {
	blobStoreContract(t, minioPool(t), nil)
}

// CA9: the constructor refuses a bucket that does not exist.
func TestGCS_Constructor_MissingBucket_Error(t *testing.T) {
	f := gcsFake(t, "memory")
	_, err := storage.NewGCSBlobStore(context.Background(), storage.GCSOptions{Bucket: "t50-does-not-exist", Endpoint: f.endpoint, Anonymous: true})
	require.Error(t, err)
	var ge *storage.GCSError
	require.True(t, errors.As(err, &ge))
	assert.Equal(t, "bucket_not_found", ge.Kind())
	assert.NotContains(t, err.Error(), f.endpoint)
}

// genReader yields n pseudo-random bytes without holding them, and reports
// their sha256 at the end.
type genReader struct {
	n, off int64
	h      hashWriter
	failAt int64 // when > 0, fail once off reaches it
	onHalf func()
}

type hashWriter interface {
	io.Writer
	Sum([]byte) []byte
}

func newGen(n int64) *genReader { return &genReader{n: n, h: sha256.New()} }

func (g *genReader) Read(p []byte) (int, error) {
	if g.failAt > 0 && g.off >= g.failAt {
		return 0, errors.New("client went away")
	}
	if g.onHalf != nil && g.off >= g.n/2 {
		g.onHalf()
		g.onHalf = nil
	}
	if g.off >= g.n {
		return 0, io.EOF
	}
	if rem := g.n - g.off; int64(len(p)) > rem {
		p = p[:rem]
	}
	for i := range p {
		p[i] = byte((g.off + int64(i)) * 2654435761 >> 13)
	}
	g.off += int64(len(p))
	_, _ = g.h.Write(p)
	return len(p), nil
}

// CA18: a 1 GiB upload streams with a heap bounded by a few chunks.
func TestGCS_Put_1GiB_BoundedHeap(t *testing.T) {
	if testing.Short() {
		t.Skip("1 GiB upload; plan §7.2 runs it outside -short")
	}
	f := gcsFake(t, "filesystem")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	const size = 1 << 30
	const chunk = 16 << 20

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak {
					peak = m.HeapInuse
				}
			}
		}
	}()
	gen := newGen(size)
	key := randomKey(t)
	err := s.Put(context.Background(), key, gen, size)
	close(stop)
	<-done
	require.NoError(t, err)
	growth := int64(peak) - int64(base.HeapInuse)
	t.Logf("CA18 heap: base %d MiB, peak %d MiB, growth %d MiB (limit %d MiB)", base.HeapInuse>>20, peak>>20, growth>>20, 3*chunk>>20)
	assert.LessOrEqual(t, growth, int64(3*chunk), "heap growth is bounded by the upload chunk, not the blob")
	sz, err := s.Size(context.Background(), key)
	require.NoError(t, err)
	assert.Equal(t, int64(size), sz)
	require.NoError(t, s.Delete(context.Background(), key))
}

// CA18: a canceled request or a failing source leaves a new key absent and
// an existing one with its previous content, on both upload paths (a
// single buffered request below the chunk size, resumable above it).
func TestGCS_Put_CtxCancelledAndReaderError_NoPartialObject(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	for _, size := range []int64{1 << 20, 40 << 20} {
		existing := randomKey(t)
		require.NoError(t, s.Put(ctx, existing, strings.NewReader("previous"), 8))
		for _, key := range []string{randomKey(t), existing} {
			cctx, cancel := context.WithCancel(ctx)
			g := newGen(size)
			g.onHalf = cancel
			require.Error(t, s.Put(cctx, key, g, size), "canceled at 50%%, size %d", size)
			cancel()

			g = newGen(size)
			g.failAt = size / 2
			require.Error(t, s.Put(ctx, key, g, size), "reader error at 50%%, size %d", size)
		}
		names := f.rawNames(t, bucket)
		for _, n := range names {
			assert.NotContains(t, n, "_append/")
		}
		rc, _, err := s.Get(ctx, existing)
		require.NoError(t, err)
		data, err := io.ReadAll(rc)
		require.NoError(t, err)
		_ = rc.Close()
		assert.Equal(t, "previous", string(data))
	}
	assert.Len(t, f.rawNames(t, bucket), 2, "the two pre-existing keys, nothing partial")
}

// writeCounter counts uploads, copies and composes per destination name,
// below the gate, the way CA20 defines a write.
type writeCounter struct {
	mu     sync.Mutex
	next   http.RoundTripper
	writes map[string]int
	reqs   int
}

func (c *writeCounter) RoundTrip(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.reqs++
	if req.Method == http.MethodPost {
		q := req.URL.Query()
		switch {
		case strings.HasPrefix(req.URL.Path, "/upload/") && q.Get("upload_id") == "":
			// The name travels in the metadata part; read it from the query
			// when the SDK sets it, else count under the path.
			name := q.Get("name")
			if name == "" {
				name = "upload"
			}
			c.writes[name]++
		case strings.HasSuffix(req.URL.Path, "/compose"):
			c.writes[objectFromPath(strings.TrimSuffix(req.URL.EscapedPath(), "/compose"))]++
		case strings.Contains(req.URL.Path, "/rewriteTo/"):
			_, dst, _ := strings.Cut(req.URL.EscapedPath(), "/rewriteTo/b/")
			c.writes[objectFromPath("/b/"+dst)]++
		}
	}
	c.mu.Unlock()
	return c.next.RoundTrip(req)
}

func objectFromPath(p string) string {
	_, obj, _ := strings.Cut(p, "/o/")
	name, _ := url.PathUnescape(obj)
	return name
}

// CA20, R12: the store writes nothing but the objects it is asked for: no
// side objects, one write per Put, nothing outside ab/cd/<key> and backups/.
func TestGCS_NoAuxiliaryObjects_WriteCountPerName(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	wc := &writeCounter{next: http.DefaultTransport, writes: map[string]int{}}
	restore := storage.SetGCSTransportForTest(wc)
	t.Cleanup(restore)
	s := f.store(t, bucket)
	ctx := context.Background()

	k1, k2 := randomKey(t), randomKey(t)
	require.NoError(t, s.Put(ctx, k1, strings.NewReader("a"), 1))
	require.NoError(t, s.Put(ctx, k1, strings.NewReader("bb"), 2))
	require.NoError(t, s.Put(ctx, k2, strings.NewReader("ccc"), 3))
	require.NoError(t, s.Put(ctx, "backups/b1.tar.gz", strings.NewReader("dddd"), 4))
	require.NoError(t, s.Delete(ctx, k2))

	names := f.rawNames(t, bucket)
	assert.ElementsMatch(t, []string{"ba/ck/backups/b1.tar.gz", k1[:2] + "/" + k1[2:4] + "/" + k1}, names)
	wc.mu.Lock()
	defer wc.mu.Unlock()
	total := 0
	for _, n := range wc.writes {
		total += n
	}
	assert.Equal(t, 4, total, "exactly one write per Put: %v", wc.writes)
}

// CA17: two logical gcs stores over one bucket; GC of one keeps a blob the
// other references.
func TestGCS_TwoLogicalStoresSameBucket(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	ctx := context.Background()
	live, orphan := randomKey(t), randomKey(t)
	s := f.store(t, bucket)
	require.NoError(t, s.Put(ctx, live, strings.NewReader("live"), 4))
	require.NoError(t, s.Put(ctx, orphan, strings.NewReader("old"), 3))

	assets := testutil.NewAssetRepo()
	require.NoError(t, assets.Create(ctx, &domain.Asset{ComponentID: "c1", RepositoryID: "r1", Repository: "repo",
		Path: "/f", BlobKey: live, BlobStoreID: "gcs-a", SizeBytes: 4}))
	stores := testutil.NewBlobStoreRepo(
		&domain.BlobStore{ID: "gcs-a", Name: "t50-gcs-a", Type: "gcs", Config: map[string]any{"bucket": bucket, "endpoint": f.endpoint, "anonymous": true}},
		&domain.BlobStore{ID: "gcs-b", Name: "t50-gcs-b", Type: "gcs", Config: map[string]any{"bucket": bucket, "endpoint": f.endpoint + "/", "anonymous": true}},
	).WithAssets(assets)
	gc := &service.BlobGCService{Assets: assets, Stores: stores, Resolver: storage.NewRegistry(nil)}
	result, err := gc.CompactStore(ctx, "t50-gcs-b", service.GCOptions{})
	require.NoError(t, err)
	assert.Empty(t, result.Errors)
	ok, err := s.Exists(ctx, live)
	require.NoError(t, err)
	assert.True(t, ok, "the blob referenced through the other logical store survives")
	ok, err = s.Exists(ctx, orphan)
	require.NoError(t, err)
	assert.False(t, ok)
}
