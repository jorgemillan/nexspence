package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// closingStore is a BlobStore that counts Close calls.
type closingStore struct {
	BlobStore
	closed atomic.Int64
}

func (c *closingStore) Close() error {
	c.closed.Add(1)
	return nil
}

// idleCounter is a base transport that counts CloseIdleConnections, the
// only thing closing a gcs store does.
type idleCounter struct {
	next   http.RoundTripper
	closed atomic.Int64
}

func (c *idleCounter) RoundTrip(r *http.Request) (*http.Response, error) { return c.next.RoundTrip(r) }
func (c *idleCounter) CloseIdleConnections()                             { c.closed.Add(1) }

// R13: an instance the registry retires is closed if it can be; others are
// simply dropped, as before.
func TestRegistry_Invalidate_ClosesRetiredCloser(t *testing.T) {
	r := NewRegistry(nil)
	local, err := NewLocalBlobStore(t.TempDir())
	require.NoError(t, err)
	closer := &closingStore{BlobStore: local}
	r.instances["gcs-1"] = closer
	r.instances["local-1"] = local

	r.Invalidate("gcs-1")
	r.Invalidate("local-1")
	r.Invalidate("absent")
	r.Invalidate("gcs-1")

	assert.Equal(t, int64(1), closer.closed.Load())
	assert.Empty(t, r.instances)
}

// R13, CA21: when two callers build the same store at once, the instance
// that loses the race is closed instead of leaking its client.
func TestRegistry_GetRaceLoser_Closed(t *testing.T) {
	counter := &idleCounter{next: http.DefaultTransport}
	restore := SetGCSTransportForTest(counter)
	defer restore()

	r := NewRegistry(nil)
	local, err := NewLocalBlobStore(t.TempDir())
	require.NoError(t, err)
	winner := &closingStore{BlobStore: local}
	probed := make(chan struct{})
	d := newGCSDouble()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/o") {
			// Another caller finishes first while this one is probing.
			r.mu.Lock()
			r.instances["gcs-race"] = winner
			r.mu.Unlock()
			close(probed)
		}
		d.ServeHTTP(w, req)
	}))
	defer srv.Close()

	got, err := r.Get(context.Background(), BlobStoreDescriptor{ID: "gcs-race", Type: "gcs",
		Config: map[string]any{"bucket": "t50-blobs", "endpoint": srv.URL, "anonymous": true}})
	require.NoError(t, err)
	<-probed
	assert.Same(t, winner, got)
	assert.Equal(t, int64(1), counter.closed.Load(), "the losing gcs instance was closed")
	assert.Zero(t, winner.closed.Load())
}

// CA38: retiring an instance does not cut a transfer that already holds it.
func TestRegistry_InFlightTransferSurvivesInvalidate(t *testing.T) {
	d := newGCSDouble()
	srv := httptest.NewServer(d)
	defer srv.Close()
	r := NewRegistry(nil)
	desc := BlobStoreDescriptor{ID: "gcs-slow", Type: "gcs",
		Config: map[string]any{"bucket": "t50-blobs", "endpoint": srv.URL, "anonymous": true}}
	ctx := context.Background()
	bs, err := r.Get(ctx, desc)
	require.NoError(t, err)
	payload := bytes.Repeat([]byte("nexspence-gcs-"), 100*1024)
	require.NoError(t, bs.Put(ctx, "slowblob", bytes.NewReader(payload), int64(len(payload))))

	d.mu.Lock()
	d.slowRead = make(chan struct{})
	d.mu.Unlock()
	rc, _, err := bs.Get(ctx, "slowblob")
	require.NoError(t, err)
	head := make([]byte, 4096)
	_, err = io.ReadFull(rc, head)
	require.NoError(t, err)

	r.Invalidate(desc.ID) // e.g. a quota-only PUT
	close(d.slowRead)
	rest, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, sha256.Sum256(payload), sha256.Sum256(append(head, rest...)))

	again, err := r.Get(ctx, desc)
	require.NoError(t, err)
	assert.NotSame(t, bs, again, "the next Get builds a fresh instance")
	require.NoError(t, bs.Put(ctx, "after", strings.NewReader("x"), 1), "the retired instance still works for whoever holds it")
}

// CA21: invalidating a cached gcs store 100 times does not grow goroutines.
func TestRegistry_Invalidate_100Cycles_GoroutinesStable(t *testing.T) {
	d := newGCSDouble()
	srv := httptest.NewServer(d)
	defer srv.Close()
	r := NewRegistry(nil)
	desc := BlobStoreDescriptor{ID: "gcs-cycle", Type: "gcs",
		Config: map[string]any{"bucket": "t50-blobs", "endpoint": srv.URL, "anonymous": true}}
	ctx := context.Background()
	cycle := func() {
		bs, err := r.Get(ctx, desc)
		require.NoError(t, err)
		_, err = bs.Exists(ctx, "__health__")
		require.NoError(t, err)
		r.Invalidate(desc.ID)
	}
	cycle()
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
