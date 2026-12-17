//go:build integration

package storage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/storage"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

func sessionPrefix(key string) string {
	return "_append/" + base64.RawURLEncoding.EncodeToString([]byte(key)) + "/"
}

func appendAll(t *testing.T, s *storage.GCSBlobStore, key string, chunks ...[]byte) []byte {
	t.Helper()
	start, _, err := s.AppendedSize(context.Background(), key)
	require.NoError(t, err)
	var all []byte
	for _, c := range chunks {
		total, err := s.AppendBlob(context.Background(), key, bytes.NewReader(c))
		require.NoError(t, err)
		all = append(all, c...)
		require.Equal(t, start+int64(len(all)), total)
	}
	return all
}

func readAll(t *testing.T, s storage.BlobStore, key string) []byte {
	t.Helper()
	rc, _, err := s.Get(context.Background(), key)
	require.NoError(t, err)
	defer rc.Close()
	data, err := io.ReadAll(rc)
	require.NoError(t, err)
	return data
}

func chunk(i, n int) []byte { return bytes.Repeat([]byte{byte('a' + i%26)}, n) }

// CA30, CA42: parts live under _append/<base64url(key)>/ and never show up
// as blobs, not even when a part's number equals an existing blob's key.
func TestGCS_Append_PartsHiddenFromListings(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	key := "_uploads/docker/" + randomKey(t)
	require.NoError(t, s.Put(ctx, key, bytes.NewReader(nil), 0))
	appendAll(t, s, key, chunk(0, 1000), chunk(1, 2000), chunk(2, 3000))

	// A real blob whose key is a part's number.
	require.NoError(t, s.Put(ctx, "00000001", strings.NewReader("blob"), 4))

	names := f.rawNames(t, bucket)
	var parts int
	for _, n := range names {
		if strings.HasPrefix(n, sessionPrefix(key)) {
			parts++
		}
	}
	assert.Equal(t, 3, parts, "parts are stored under the session prefix: %v", names)

	entries, err := s.ListEntries(ctx)
	require.NoError(t, err)
	byKey := map[string]storage.BlobEntry{}
	for _, e := range entries {
		_, dup := byKey[e.Key]
		assert.False(t, dup, "one entry per key: %s", e.Key)
		byKey[e.Key] = e
	}
	assert.Len(t, byKey, 2)
	assert.Equal(t, int64(0), byKey[key].Size, "the session's placeholder, not its parts")
	assert.Equal(t, int64(4), byKey["00000001"].Size, "the blob keeps its own size")

	keys, err := s.ListKeys(ctx)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{key, "00000001"}, keys)
	all, err := s.ListEntriesWithPrefix(ctx, "")
	require.NoError(t, err)
	assert.Len(t, all, 2)
	used, err := s.UsedBytes(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(4), used, "parts are not counted")

	size, ok, err := s.AppendedSize(ctx, key)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, int64(6000), size)

	// GC with min_age 0 must not touch the blob named like a part.
	gcStores := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: "gcs-x", Name: "t50-gcs-x", Type: "gcs",
		Config: map[string]any{"bucket": bucket, "endpoint": f.endpoint, "anonymous": true}})
	assets := testutil.NewAssetRepo()
	require.NoError(t, assets.Create(ctx, &domain.Asset{ComponentID: "c", RepositoryID: "r", Repository: "r",
		Path: "/x", BlobKey: "00000001", BlobStoreID: "gcs-x", SizeBytes: 4}))
	gc := &service.BlobGCService{Assets: assets, Stores: gcStores.WithAssets(assets), Resolver: storage.NewRegistry(nil)}
	_, err = gc.CompactStore(ctx, "t50-gcs-x", service.GCOptions{})
	require.NoError(t, err)
	assert.Equal(t, "blob", string(readAll(t, s, "00000001")))
}

// CA30: an abandoned session and parts without a placeholder are reclaimed by
// the existing GC through Delete; a live session survives a 24 h grace.
func TestGCS_Append_AbandonedSession_CollectedByGC(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	abandoned := "_uploads/docker/" + randomKey(t)
	orphanParts := "_uploads/docker/" + randomKey(t)
	require.NoError(t, s.Put(ctx, abandoned, bytes.NewReader(nil), 0))
	appendAll(t, s, abandoned, chunk(0, 100), chunk(1, 100))
	appendAll(t, s, orphanParts, chunk(2, 100))

	entries, err := s.ListEntries(ctx)
	require.NoError(t, err)
	var synthetic *storage.BlobEntry
	for i := range entries {
		if entries[i].Key == orphanParts {
			synthetic = &entries[i]
		}
	}
	require.NotNil(t, synthetic, "parts without a placeholder appear as one entry under the session key")
	assert.Equal(t, int64(0), synthetic.Size)
	keys, err := s.ListKeys(ctx)
	require.NoError(t, err)
	assert.NotContains(t, keys, orphanParts, "synthetic entries only appear in ListEntries")
	withPrefix, err := s.ListEntriesWithPrefix(ctx, "_uploads/")
	require.NoError(t, err)
	for _, e := range withPrefix {
		assert.NotEqual(t, orphanParts, e.Key)
	}

	stores := testutil.NewBlobStoreRepo(&domain.BlobStore{ID: "gcs-gc", Name: "t50-gcs-gc", Type: "gcs", UsedBytes: 0,
		Config: map[string]any{"bucket": bucket, "endpoint": f.endpoint, "anonymous": true}})
	gc := &service.BlobGCService{Assets: testutil.NewAssetRepo(), Stores: stores, Resolver: storage.NewRegistry(nil)}
	res, err := gc.CompactStore(ctx, "t50-gcs-gc", service.GCOptions{MinAge: 24 * 60 * 60 * 1e9})
	require.NoError(t, err)
	assert.Zero(t, res.Orphans, "recent sessions survive a 24 h grace")
	assert.NotEmpty(t, f.rawNames(t, bucket))

	res, err = gc.CompactStore(ctx, "t50-gcs-gc", service.GCOptions{})
	require.NoError(t, err)
	assert.Empty(t, res.Errors)
	assert.Equal(t, 2, res.Orphans)
	assert.Empty(t, f.rawNames(t, bucket), "placeholder and every part are gone")
	got, err := stores.Get(ctx, "t50-gcs-gc")
	require.NoError(t, err)
	assert.Equal(t, int64(0), got.UsedBytes, "parts never counted, nothing to subtract")
}

// CA30: Delete(key) removes the session's parts too.
func TestGCS_Append_Delete_RemovesParts(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	key := "_uploads/docker/" + randomKey(t)
	require.NoError(t, s.Put(context.Background(), key, bytes.NewReader(nil), 0))
	appendAll(t, s, key, chunk(0, 10), chunk(1, 10))
	require.NoError(t, s.Delete(context.Background(), key))
	assert.Empty(t, f.rawNames(t, bucket))
}

// cutter fails one chosen mutating request after it reached the server —
// the response is lost — and lets every other request through.
type cutter struct {
	next  http.RoundTripper
	cutAt int64 // 1-based index of the mutating request to cut; 0 = off
	seen  atomic.Int64
}

var errCut = errors.New("t50 cut after the request")

func (c *cutter) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(req)
	if req.Method == http.MethodGet || c.cutAt == 0 {
		return resp, err
	}
	if c.seen.Add(1) == c.cutAt && err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, errCut
	}
	return resp, err
}

// CA31: FinalizeAppend interrupted after any of its requests, then repeated,
// publishes exactly the seed plus the appended bytes, once.
func TestGCS_Append_Finalize_Idempotent_AllCutPoints(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	c := &cutter{next: http.DefaultTransport}
	restore := storage.SetGCSTransportForTest(c)
	t.Cleanup(restore)
	s := f.store(t, bucket)
	ctx := context.Background()
	seed := []byte("seed-content-")
	var chunks [][]byte
	for i := 0; i < 40; i++ { // > 32: one level of intermediates
		chunks = append(chunks, chunk(i, 100+i))
	}
	want := append(append([]byte{}, seed...), bytes.Join(chunks, nil)...)

	for cut := int64(1); ; cut++ {
		key := fmt.Sprintf("cut-%03d-%s", cut, randomKey(t))
		c.cutAt = 0
		require.NoError(t, s.Put(ctx, key, bytes.NewReader(seed), int64(len(seed))))
		appendAll(t, s, key, chunks...)

		c.seen.Store(0)
		c.cutAt = cut
		err := s.FinalizeAppend(ctx, key)
		c.cutAt = 0
		if err == nil {
			assert.Equal(t, sha256.Sum256(want), sha256.Sum256(readAll(t, s, key)))
			t.Logf("CA31: %d cut points covered", cut-1)
			require.Greater(t, cut, int64(40), "the finalize has more requests than parts")
			break
		}
		require.NoError(t, s.FinalizeAppend(ctx, key), "repeat after a cut at request %d", cut)
		assert.Equal(t, sha256.Sum256(want), sha256.Sum256(readAll(t, s, key)), "cut at request %d", cut)
		require.NoError(t, s.FinalizeAppend(ctx, key), "a third call is a no-op")
		assert.Equal(t, sha256.Sum256(want), sha256.Sum256(readAll(t, s, key)))
		for _, n := range f.rawNames(t, bucket) {
			assert.False(t, strings.HasPrefix(n, sessionPrefix(key)), "cut %d left %s", cut, n)
		}
		size, ok, err := s.AppendedSize(ctx, key)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, int64(len(want)), size)
		require.NoError(t, s.Delete(ctx, key))
	}
}

// CA31: FinalizeAppend and AbortAppend twice; FinalizeAppend without session.
func TestGCS_Append_FinalizeTwice_AbortTwice(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	key := randomKey(t)
	want := appendAll(t, s, key, chunk(0, 5), chunk(1, 6))
	require.NoError(t, s.FinalizeAppend(ctx, key))
	require.NoError(t, s.FinalizeAppend(ctx, key))
	assert.Equal(t, want, readAll(t, s, key))
	require.NoError(t, s.FinalizeAppend(ctx, randomKey(t)), "no session: no-op")

	other := randomKey(t)
	appendAll(t, s, other, chunk(2, 7))
	require.NoError(t, s.AbortAppend(ctx, other))
	require.NoError(t, s.AbortAppend(ctx, other))
	_, ok, err := s.AppendedSize(ctx, other)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, []string{key[:2] + "/" + key[2:4] + "/" + key}, f.rawNames(t, bucket))
}

// CA31: TruncateBlob only shrinks, back to a part boundary.
func TestGCS_Append_Truncate_OnlyShrinksAtPartBoundary(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	key := "_uploads/docker/" + randomKey(t)
	require.NoError(t, s.Put(ctx, key, bytes.NewReader(nil), 0))
	appendAll(t, s, key, chunk(0, 10), chunk(1, 20), chunk(2, 30))

	require.Error(t, s.TruncateBlob(ctx, key, 61), "never grows")
	require.Error(t, s.TruncateBlob(ctx, key, 45), "not inside a part")
	size, _, err := s.AppendedSize(ctx, key)
	require.NoError(t, err)
	assert.Equal(t, int64(60), size, "a refused truncate changes nothing")

	require.NoError(t, s.TruncateBlob(ctx, key, 30))
	size, _, err = s.AppendedSize(ctx, key)
	require.NoError(t, err)
	assert.Equal(t, int64(30), size)
	total, err := s.AppendBlob(ctx, key, bytes.NewReader(chunk(3, 5)))
	require.NoError(t, err)
	assert.Equal(t, int64(35), total)
	require.NoError(t, s.FinalizeAppend(ctx, key))
	want := append(append(chunk(0, 10), chunk(1, 20)...), chunk(3, 5)...)
	assert.Equal(t, want, readAll(t, s, key))

	require.Error(t, s.TruncateBlob(ctx, randomKey(t), 0), "no session")
}

// barrierReader blocks its first Read until both racing appends got there,
// so both have listed the session before either writes.
type barrierReader struct {
	data    []byte
	off     int
	arrived *sync.WaitGroup
	once    sync.Once
}

func (b *barrierReader) Read(p []byte) (int, error) {
	b.once.Do(func() {
		b.arrived.Done()
		b.arrived.Wait()
	})
	if b.off >= len(b.data) {
		return 0, io.EOF
	}
	n := copy(p, b.data[b.off:])
	b.off += n
	return n, nil
}

// CA31: two appends racing on one session: one fails, the session is intact.
func TestGCS_Append_TwoConcurrentAppends_OneFails(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	key := "_uploads/docker/" + randomKey(t)
	require.NoError(t, s.Put(ctx, key, bytes.NewReader(nil), 0))
	first := appendAll(t, s, key, chunk(0, 100))

	var arrived sync.WaitGroup
	arrived.Add(2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = s.AppendBlob(ctx, key, &barrierReader{data: chunk(i+1, 50), arrived: &arrived})
		}(i)
	}
	wg.Wait()
	failed := 0
	winner := -1
	for i, err := range errs {
		if err != nil {
			failed++
		} else {
			winner = i
		}
	}
	require.Equal(t, 1, failed, "exactly one of the racing appends fails: %v", errs)
	require.NoError(t, s.FinalizeAppend(ctx, key))
	assert.Equal(t, append(first, chunk(winner+1, 50)...), readAll(t, s, key))
}

// CA31: sessions beyond 32 and 1024 parts compose through a tree.
func TestGCS_Append_ManyParts_TreeCompose(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	s := f.store(t, bucket)
	ctx := context.Background()
	key := randomKey(t)
	var want []byte
	for i := 0; i < 1030; i++ {
		c := []byte(fmt.Sprintf("part-%04d;", i))
		_, err := s.AppendBlob(ctx, key, bytes.NewReader(c))
		require.NoError(t, err)
		want = append(want, c...)
	}
	require.NoError(t, s.FinalizeAppend(ctx, key))
	assert.Equal(t, sha256.Sum256(want), sha256.Sum256(readAll(t, s, key)))
	assert.Len(t, f.rawNames(t, bucket), 1)
}

// R20, CA31: another instance (another node) continues the session.
func TestGCS_Append_SecondInstanceContinues(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	a, b := f.store(t, bucket), f.store(t, bucket)
	ctx := context.Background()
	key := "_uploads/docker/" + randomKey(t)
	require.NoError(t, a.Put(ctx, key, bytes.NewReader(nil), 0))
	want := appendAll(t, a, key, chunk(0, 10))
	want = append(want, appendAll(t, b, key, chunk(1, 11))...)
	total, err := a.AppendBlob(ctx, key, bytes.NewReader(chunk(2, 12)))
	require.NoError(t, err)
	want = append(want, chunk(2, 12)...)
	assert.Equal(t, int64(len(want)), total)
	require.NoError(t, b.FinalizeAppend(ctx, key))
	assert.Equal(t, want, readAll(t, a, key))
}

// CA38: a session continues and finishes on an instance the registry has
// already retired (a quota-only PUT in between).
func TestGCS_Append_SlowSessionSurvivesInvalidate(t *testing.T) {
	f := gcsFake(t, "memory")
	bucket := f.newBucket(t)
	r := storage.NewRegistry(nil)
	desc := storage.BlobStoreDescriptor{ID: "gcs-inv", Type: "gcs",
		Config: map[string]any{"bucket": bucket, "endpoint": f.endpoint, "anonymous": true}}
	ctx := context.Background()
	bs, err := r.Get(ctx, desc)
	require.NoError(t, err)
	as := bs.(storage.AppendableBlobStore)
	key := "_uploads/docker/" + randomKey(t)
	require.NoError(t, bs.Put(ctx, key, bytes.NewReader(nil), 0))
	_, err = as.AppendBlob(ctx, key, bytes.NewReader(chunk(0, 1000)))
	require.NoError(t, err)
	r.Invalidate(desc.ID)
	_, err = as.AppendBlob(ctx, key, bytes.NewReader(chunk(1, 1000)))
	require.NoError(t, err)
	require.NoError(t, as.FinalizeAppend(ctx, key))
	assert.Equal(t, sha256.Sum256(append(chunk(0, 1000), chunk(1, 1000)...)), sha256.Sum256(readAll(t, bs, key)))
}
