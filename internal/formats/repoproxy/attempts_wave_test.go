package repoproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/base"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// A wave of clients missing the same blob shares the owner's answer. When the
// upstream only answered with a web page, that refusal is shared like a 404:
// the waiters do not ask the upstream again, each one in every layout.
func TestServeGET_Attempts_HTMLRefusalSharedWithWaiters(t *testing.T) {
	for _, groupMember := range []bool{false, true} {
		name := "direct"
		if groupMember {
			name = "group member"
		}
		t.Run(name, func(t *testing.T) {
			const waiters = 19
			var hits atomic.Int32
			started := make(chan struct{})
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if hits.Add(1) == 1 {
					close(started)
					<-release
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<html><body>Sign in</body></html>"))
			}))
			t.Cleanup(server.Close)
			orig := UpstreamClient
			UpstreamClient = server.Client()
			t.Cleanup(func() { UpstreamClient = orig })

			repo := mkProxyRepo(t.Name(), map[string]any{"remote_url": server.URL + "/rp"})
			lookups := make(chan struct{}, 100)
			d := formats.Deps{Assets: observedAssets{testutil.NewAssetRepo(), lookups}, Components: testutil.NewComponentRepo(), Blobs: testutil.NewBlobStoreRepo(), BlobStore: testutil.NewBlobStore()}
			path := "/blobs/img/sha256:" + strings.Repeat("ab", 32)
			opts := ServeOptions{Attempts: func(context.Context) []UpstreamAttempt {
				return []UpstreamAttempt{
					{Path: "/v2/img" + strings.TrimPrefix(path, "/blobs/img"), RejectHTML: true},
					{Base: server.URL, Path: "/v2/rp/img" + strings.TrimPrefix(path, "/blobs/img"), RejectHTML: true, AnswerTimeout: OCIPathPrefixAttemptTimeout()},
				}
			}}

			type served struct {
				w      *httptest.ResponseRecorder
				c      *gin.Context
				result <-chan error
			}
			start := func() served {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodGet, path, nil)
				if groupMember {
					c.Set(formats.GroupMemberKey, true)
				}
				result := make(chan error, 1)
				go func() {
					result <- ServeGETWithOptions(c, d, repo, path, "", base.Coords{}, "application/octet-stream", 0, opts)
				}()
				return served{w, c, result}
			}

			clients := []served{start()}
			<-started
			// The owner performs its initial lookup and its ownership recheck.
			awaitLookup(t, lookups)
			awaitLookup(t, lookups)
			for range waiters {
				clients = append(clients, start())
			}
			for range waiters {
				awaitLookup(t, lookups)
			}
			close(release)

			var owner string
			for i, client := range clients {
				if err := receiveFill(t, mapFill(client.result, client.w)).err; err != nil {
					t.Fatalf("client %d: %v", i, err)
				}
				status := client.c.Writer.Status()
				switch {
				case groupMember:
					if status != http.StatusNotFound || client.c.GetInt(formats.UpstreamFailureKey) != http.StatusBadGateway {
						t.Fatalf("client %d: status %d, failure %d: a member that could not answer is a miss",
							i, status, client.c.GetInt(formats.UpstreamFailureKey))
					}
				case status != http.StatusBadGateway:
					t.Fatalf("client %d: status %d, want 502: %s", i, status, client.w.Body.String())
				case i == 0:
					owner = client.w.Body.String()
				case client.w.Body.String() != owner:
					t.Fatalf("client %d: body %q, the owner got %q", i, client.w.Body.String(), owner)
				}
				if strings.Contains(client.w.Body.String(), "Sign in") {
					t.Fatalf("client %d: the page reached the client", i)
				}
			}
			if got := hits.Load(); got != 2 {
				t.Fatalf("upstream requests: %d, want 2 (one per layout, for the whole wave)", got)
			}
			if asset, _ := d.Assets.GetByPath(context.Background(), repo.Name, path); asset != nil {
				t.Fatal("a web page was cached")
			}
		})
	}
}

// mapFill adapts a ServeGETWithOptions result to receiveFill.
func mapFill(result <-chan error, w *httptest.ResponseRecorder) <-chan fillResult {
	out := make(chan fillResult, 1)
	go func() { out <- fillResult{w: w, err: <-result} }()
	return out
}
