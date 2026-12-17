package storage

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	gcs "cloud.google.com/go/storage"
)

// GCS implements AppendableBlobStore with immutable parts and a server-side
// compose. Objects cannot grow in place, and GCS allows about one write per
// second to the same object name, so nothing is rewritten per chunk: each
// AppendBlob writes one new part, and FinalizeAppend composes the parts into
// the key once (R12, R20).
//
// A session for key lives under the reserved root prefix
//
//	_append/<base64url(key)>/<n>          parts, n = 0, 1, 2, ... (fixed width)
//	_append/<base64url(key)>/c<level>-<i> compose intermediates
//
// with no state anywhere else, so any replica can continue a push another one
// started. Whatever the key held when the session began (the seed) is copied
// to part 0, and the compose writes the key from parts only: the key is never
// a source, so repeating FinalizeAppend after a failure at any step yields
// the same bytes. Part 0 is deleted first when a session is cleaned up: a
// prefix without part 0 is the leftover of a finished session, never a live
// one.

// errGCSSessionIncomplete reports an append session with a missing part.
var errGCSSessionIncomplete = errors.New("append session is missing a part")

// gcsComposeMax is the number of sources one compose request takes.
const gcsComposeMax = 32

// gcsPartWidth zero-pads part numbers so names sort like their numbers.
const gcsPartWidth = 8

// gcsPart is one object of an append session.
type gcsPart struct {
	n    int
	name string
	size int64
}

// gcsSession is the listing of key's session prefix.
type gcsSession struct {
	parts []gcsPart // numbered parts, in order
	other []string  // intermediates and any leftover object
}

func (st *gcsSession) total() int64 {
	var t int64
	for _, p := range st.parts {
		t += p.size
	}
	return t
}

// live reports whether the session's parts are 0..n-1, all there.
func (st *gcsSession) live() bool {
	if len(st.parts) == 0 {
		return false
	}
	for i, p := range st.parts {
		if p.n != i {
			return false
		}
	}
	return true
}

func gcsPartName(key string, n int) string {
	return gcsSessionPrefix(key) + fmt.Sprintf("%0*d", gcsPartWidth, n)
}

func gcsIntermediateName(key string, level, i int) string {
	return gcsSessionPrefix(key) + "c" + strconv.Itoa(level) + "-" + strconv.Itoa(i)
}

// loadSession lists key's session. A prefix holding objects but no part 0
// is what an interrupted cleanup leaves behind; it is removed here, and the
// key reads as having no session.
func (s *GCSBlobStore) loadSession(ctx context.Context, key, op string) (*gcsSession, error) {
	st, err := s.listSession(ctx, key, op)
	if err != nil {
		return nil, err
	}
	if len(st.parts) == 0 && len(st.other) == 0 {
		return st, nil
	}
	if len(st.parts) == 0 || st.parts[0].n != 0 {
		if err := s.removeSession(ctx, st, op); err != nil {
			return nil, err
		}
		return &gcsSession{}, nil
	}
	if !st.live() {
		// Part 0 is there but a later one is missing: nothing this store
		// does leaves that, and composing around the hole would publish
		// the wrong bytes.
		return nil, &GCSError{kind: gcsKindRequest, op: op, cause: errGCSSessionIncomplete}
	}
	return st, nil
}

// listSession lists the objects under key's session prefix.
func (s *GCSBlobStore) listSession(ctx context.Context, key, op string) (*gcsSession, error) {
	prefix := gcsSessionPrefix(key)
	st := &gcsSession{}
	err := s.listObjects(ctx, prefix, op, func(a *gcs.ObjectAttrs) {
		rest := strings.TrimPrefix(a.Name, prefix)
		if n, err := strconv.Atoi(rest); err == nil && len(rest) == gcsPartWidth && n >= 0 {
			st.parts = append(st.parts, gcsPart{n: n, name: a.Name, size: a.Size})
			return
		}
		st.other = append(st.other, a.Name)
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(st.parts, func(i, j int) bool { return st.parts[i].n < st.parts[j].n })
	return st, nil
}

// removeSession deletes a session's objects, part 0 first.
func (s *GCSBlobStore) removeSession(ctx context.Context, st *gcsSession, op string) error {
	names := make([]string, 0, len(st.parts)+len(st.other))
	for _, p := range st.parts {
		names = append(names, p.name)
	}
	names = append(names, st.other...)
	for _, n := range names {
		if err := s.bucket.Object(n).Delete(ctx); err != nil && !errors.Is(err, gcs.ErrObjectNotExist) {
			return classifyGCSError(op, err)
		}
	}
	return nil
}

// countingReader counts what passes through.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// AppendBlob writes everything r yields as the session's next part and
// returns the session's total. The part is written only if its name is still
// free, so of two appends racing on one session one fails and neither
// overwrites the other's part.
func (s *GCSBlobStore) AppendBlob(ctx context.Context, key string, r io.Reader) (int64, error) {
	st, err := s.loadSession(ctx, key, "append")
	if err != nil {
		return 0, err
	}
	br := bufio.NewReader(r)
	if _, err := br.Peek(1); err != nil {
		if errors.Is(err, io.EOF) {
			// Nothing to append: no part, the session (or the key) stays.
			size, _, err := s.AppendedSize(ctx, key)
			return size, err
		}
		return 0, classifyGCSError("append", err)
	}
	if len(st.parts) == 0 {
		if err := s.seedSession(ctx, key, st); err != nil {
			return 0, err
		}
	}
	cr := &countingReader{r: br}
	next := s.bucket.Object(gcsPartName(key, len(st.parts))).If(gcs.Conditions{DoesNotExist: true})
	if err := s.upload(ctx, next, cr, "append"); err != nil {
		return 0, err
	}
	return st.total() + cr.n, nil
}

// seedSession copies what the key holds now into part 0, server side, so the
// appended bytes extend it. An empty or missing key needs no seed.
func (s *GCSBlobStore) seedSession(ctx context.Context, key string, st *gcsSession) error {
	attrs, err := s.object(key).Attrs(ctx)
	if errors.Is(err, gcs.ErrObjectNotExist) {
		return nil
	}
	if err != nil {
		return classifyGCSError("append", err)
	}
	if attrs.Size == 0 {
		return nil
	}
	name := gcsPartName(key, 0)
	dst := s.bucket.Object(name).If(gcs.Conditions{DoesNotExist: true})
	if _, err := dst.CopierFrom(s.object(key).Generation(attrs.Generation)).Run(ctx); err != nil {
		return classifyGCSError("append", err)
	}
	st.parts = append(st.parts, gcsPart{n: 0, name: name, size: attrs.Size})
	return nil
}

// TruncateBlob shrinks the session back to size. Parts are immutable, so it
// only goes back to a part boundary — what the OCI upload path does when a
// chunk crosses its size cap — and refuses anything inside a part, as the
// Azure backend refuses to cut into staged blocks.
func (s *GCSBlobStore) TruncateBlob(ctx context.Context, key string, size int64) error {
	st, err := s.loadSession(ctx, key, "truncate")
	if err != nil {
		return err
	}
	if len(st.parts) == 0 {
		return fmt.Errorf("gcs truncate %s: %w", key, errNoAppendSession)
	}
	total := st.total()
	if size > total {
		return fmt.Errorf("gcs truncate %s: %d is past the %d bytes appended", key, size, total)
	}
	keep := -1
	var sum int64
	for i := 0; i <= len(st.parts); i++ {
		if sum == size {
			keep = i
			break
		}
		if i < len(st.parts) {
			sum += st.parts[i].size
		}
	}
	if keep < 0 {
		return fmt.Errorf("gcs truncate %s: %d falls inside an appended part; only whole parts can be rolled back", key, size)
	}
	if keep == 0 {
		// Dropping part 0 too: only sound when the key itself holds nothing
		// (a session that started on an empty placeholder), else the seed
		// would come back as the session's content.
		attrs, err := s.object(key).Attrs(ctx)
		if err == nil && attrs.Size > 0 {
			return fmt.Errorf("gcs truncate %s: rolling back to 0 would discard the blob the upload started from", key)
		}
		if err != nil && !errors.Is(err, gcs.ErrObjectNotExist) {
			return classifyGCSError("truncate", err)
		}
	}
	// Newest first: a cut leaves a shorter, still valid session.
	for i := len(st.parts) - 1; i >= keep; i-- {
		if err := s.bucket.Object(st.parts[i].name).Delete(ctx); err != nil && !errors.Is(err, gcs.ErrObjectNotExist) {
			return classifyGCSError("truncate", err)
		}
	}
	return nil
}

// AppendedSize returns the bytes appended so far: the session's parts while
// one is open, else the key's own size (the contract the OCI path relies on
// to know a session exists).
func (s *GCSBlobStore) AppendedSize(ctx context.Context, key string) (int64, bool, error) {
	st, err := s.loadSession(ctx, key, "append")
	if err != nil {
		return 0, false, err
	}
	if len(st.parts) > 0 {
		return st.total(), true, nil
	}
	exists, err := s.Exists(ctx, key)
	if err != nil || !exists {
		return 0, false, err
	}
	size, err := s.Size(ctx, key)
	if err != nil {
		return 0, false, err
	}
	return size, true, nil
}

// FinalizeAppend composes the session's parts into the key, through a tree
// of intermediates when there are more than 32, then removes the session.
// The key is never a compose source and intermediate names are
// deterministic, so a repeat after a failure at any step — or a second call
// after success — produces exactly the appended bytes. No session: no-op.
func (s *GCSBlobStore) FinalizeAppend(ctx context.Context, key string) error {
	st, err := s.loadSession(ctx, key, "finalize")
	if err != nil {
		return err
	}
	if len(st.parts) == 0 {
		return nil
	}
	sources := make([]string, len(st.parts))
	for i, p := range st.parts {
		sources[i] = p.name
	}
	for level := 0; len(sources) > gcsComposeMax; level++ {
		var next []string
		for i := 0; i*gcsComposeMax < len(sources); i++ {
			end := min((i+1)*gcsComposeMax, len(sources))
			name := gcsIntermediateName(key, level, i)
			if err := s.compose(ctx, s.bucket.Object(name), sources[i*gcsComposeMax:end]); err != nil {
				return err
			}
			next = append(next, name)
		}
		sources = next
	}
	if err := s.compose(ctx, s.object(key), sources); err != nil {
		return err
	}
	// The key holds the result; everything under the prefix can go. A
	// listing again so intermediates of an earlier, interrupted attempt go
	// too.
	done, err := s.listSession(ctx, key, "finalize")
	if err != nil {
		return err
	}
	return s.removeSession(ctx, done, "finalize")
}

func (s *GCSBlobStore) compose(ctx context.Context, dst *gcs.ObjectHandle, sources []string) error {
	srcs := make([]*gcs.ObjectHandle, len(sources))
	for i, n := range sources {
		srcs[i] = s.bucket.Object(n)
	}
	if _, err := dst.ComposerFrom(srcs...).Run(ctx); err != nil {
		return classifyGCSError("finalize", err)
	}
	return nil
}

// AbortAppend discards an unfinished session's parts. Idempotent; no-op
// without a session.
func (s *GCSBlobStore) AbortAppend(ctx context.Context, key string) error {
	st, err := s.listSession(ctx, key, "abort")
	if err != nil {
		return err
	}
	return s.removeSession(ctx, st, "abort")
}

var _ AppendableBlobStore = (*GCSBlobStore)(nil)
