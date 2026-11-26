package group_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// An OCI group whose proxy member has remote_auth "gcp": the member that
// cannot authenticate answers the fixed 502 in the Docker envelope, and the
// group relays it as it relays any member's 502 — the walk stops there, the
// members behind it are not asked, and the answer is never a 401 or a 404.

const (
	grpGARHost   = "europe-west1-docker.pkg.dev"
	grpGARRemote = "https://" + grpGARHost
	grpGARImage  = "t52-proj/t52-docker/img"
	grpGARBearer = "Bearer t52-bearer-1"
	grpBlob      = "t52 layer bytes"
	grpEnvelope  = `{"errors":[{"code":"UNKNOWN","message":"upstream authentication failed"}]}`
)

type grpHop struct{ path, auth string }

// grpGAR answers like Artifact Registry for grpGARHost and hands every other
// host to the default transport. Its realm hands out a Bearer token for
// Basic oauth2accesstoken:<token>, or refuses or fails per realmMode.
type grpGAR struct {
	mu        sync.Mutex
	hops      []grpHop
	realmMode string // "", "401", "403", "503", "cut"
}

func (g *grpGAR) recorded() []grpHop {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]grpHop(nil), g.hops...)
}

func grpReply(req *http.Request, status int, hdr http.Header, body string) *http.Response {
	if hdr == nil {
		hdr = http.Header{}
	}
	return &http.Response{
		StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: hdr, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req,
	}
}

func (g *grpGAR) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != grpGARHost {
		return http.DefaultTransport.RoundTrip(req)
	}
	g.mu.Lock()
	g.hops = append(g.hops, grpHop{path: req.URL.Path, auth: req.Header.Get("Authorization")})
	mode := g.realmMode
	g.mu.Unlock()

	if req.URL.Path == "/v2/token" {
		switch mode {
		case "cut":
			return nil, errors.New("connection reset by peer")
		case "401", "403", "503":
			var code int
			_, _ = fmt.Sscan(mode, &code)
			return grpReply(req, code, nil, `{"errors":[{"code":"DENIED","message":"t52-realm-detail"}]}`), nil
		}
		user, pass, ok := req.BasicAuth()
		if !ok || user != "oauth2accesstoken" || !strings.HasPrefix(pass, "t52-tok-") {
			return grpReply(req, http.StatusUnauthorized, nil, ""), nil
		}
		return grpReply(req, http.StatusOK, nil, `{"token":"t52-bearer-1"}`), nil
	}
	if req.Header.Get("Authorization") != grpGARBearer {
		challenge := fmt.Sprintf(`Bearer realm="%s/v2/token",service=%q,scope="repository:%s:pull"`,
			grpGARRemote, grpGARHost, grpGARImage)
		return grpReply(req, http.StatusUnauthorized, http.Header{"Www-Authenticate": {challenge}}, ""), nil
	}
	if strings.Contains(req.URL.Path, "/blobs/") {
		return grpReply(req, http.StatusOK, http.Header{"Content-Type": {"application/octet-stream"}}, grpBlob), nil
	}
	return grpReply(req, http.StatusOK, http.Header{"Content-Type": {"application/vnd.oci.image.manifest.v1+json"}}, ociImageManifest), nil
}

// cloudGroup is t52-grp over a hosted member, the gcp proxy and, behind it,
// t52-next: a plain proxy that holds the same image. The returned counter is
// how many requests reached t52-next's upstream.
type cloudGroup struct {
	gar  *grpGAR
	next *atomic.Int32
	r    http.Handler
	hook *grpDispatcher
}

func newCloudGroup(t *testing.T) cloudGroup {
	t.Helper()
	cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}})
	gar := &grpGAR{}
	orig := repoproxy.UpstreamClient
	repoproxy.UpstreamClient = &http.Client{Transport: gar}
	t.Cleanup(func() { repoproxy.UpstreamClient = orig })

	next := &atomic.Int32{}
	nextUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.Add(1)
		if strings.Contains(r.URL.Path, "/blobs/") {
			_, _ = io.WriteString(w, grpBlob)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		_, _ = io.WriteString(w, ociImageManifest)
	}))
	t.Cleanup(nextUp.Close)

	gcp := proxyOCI("t52-gar", grpGARRemote)
	gcp.ProxyConfig["remote_auth"] = "gcp"
	hosted := hostedOCI("t52-h")
	nextRepo := proxyOCI("t52-next", nextUp.URL)
	grp := ociGroup("t52-grp", "t52-h", "t52-gar", "t52-next")

	hook := &grpDispatcher{}
	r := ociGroupEngineWithDeps(func(d *formats.Deps) { d.Webhooks = hook }, grp, hosted, gcp, nextRepo)
	pushOCIManifest(t, r, "t52-h", "t52-hosted/app", "1", ociImageManifest)
	return cloudGroup{gar: gar, next: next, r: r, hook: hook}
}

type grpDispatcher struct {
	mu     sync.Mutex
	events []domain.WebhookPayload
}

func (d *grpDispatcher) Dispatch(p domain.WebhookPayload) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, p)
}

// proxyErrors are the proxy.error events; pushing to the hosted member
// dispatches events of its own.
func (d *grpDispatcher) proxyErrors() []domain.WebhookPayload {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []domain.WebhookPayload
	for _, e := range d.events {
		if e.Event == domain.EventProxyError {
			out = append(out, e)
		}
	}
	return out
}

func (g cloudGroup) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/repository/t52-grp"+path, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	w := httptest.NewRecorder()
	g.r.ServeHTTP(w, req)
	return w
}

// grpPulls are the two requests a pull of the GAR image makes.
var grpPulls = []struct{ name, path string }{
	{"manifest", "/v2/" + grpGARImage + "/manifests/1"},
	{"blob", "/v2/" + grpGARImage + "/blobs/" + ociDigest(grpBlob)},
}

// assertMemberCutTheWalk checks the group answered t52-gar's opaque 502, that
// t52-next was never asked, and that the webhook said nothing more.
func assertMemberCutTheWalk(t *testing.T, g cloudGroup, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusBadGateway, w.Code, "a gcp member that cannot authenticate is a 502, never a 401 or a 404: %s", w.Body.String())
	assert.JSONEq(t, grpEnvelope, w.Body.String())
	assert.Equal(t, "t52-gar", w.Header().Get("X-Nexspence-Source"))
	assert.NotContains(t, w.Body.String(), "t52-detail-")
	assert.NotContains(t, w.Body.String(), "t52-realm-detail")
	assert.Zero(t, g.next.Load(), "the member in 502 stops the walk: t52-next is not asked")
	for _, e := range g.hook.proxyErrors() {
		assert.Equal(t, repoproxy.UpstreamAuthFailedMessage, e.Asset["error"])
		assert.NotContains(t, fmt.Sprint(e.Asset), "t52-detail-")
	}
}

// CA23: with a token, the hosted image and the GAR image both pull through
// the group, each from its own member.
func TestCloudAuth_GroupPullsHostedAndGAR(t *testing.T) {
	g := newCloudGroup(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})

	w := g.get("/v2/t52-hosted/app/manifests/1")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "t52-h", w.Header().Get("X-Nexspence-Source"))

	for _, p := range grpPulls {
		w := g.get(p.path)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", p.name, w.Body.String())
		assert.Equal(t, "t52-gar", w.Header().Get("X-Nexspence-Source"), p.name)
	}
	assert.Zero(t, g.next.Load())
	hops := g.gar.recorded()
	require.NotEmpty(t, hops)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))
	for _, h := range hops {
		if h.path == "/v2/token" {
			assert.Equal(t, basic, h.auth)
		} else {
			assert.NotEqual(t, basic, h.auth, "the cloud credential goes to the realm only: %s", h.path)
		}
	}
}

// CA23, CA32: no token — the gcp member answers the fixed 502 and covers
// t52-next, which has the image too. Nothing reaches the GAR.
func TestCloudAuth_GroupMemberWithoutTokenIsOpaque502(t *testing.T) {
	for _, p := range grpPulls {
		t.Run(p.name, func(t *testing.T) {
			g := newCloudGroup(t)
			cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})

			w := g.get(p.path)

			assertMemberCutTheWalk(t, g, w)
			assert.Empty(t, g.gar.recorded())
			assert.NotEmpty(t, g.hook.proxyErrors(), "the failure is reported on the proxy.error webhook")
		})
	}
}

// CA31: the realm refuses or fails — through the group too, the answer is the
// fixed 502 (never the 401 the mask would turn into a 404), and after the
// challenge no request goes without Authorization.
func TestCloudAuth_GroupMemberRealmFailureIsOpaque502(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))
	for _, mode := range []string{"401", "403", "503", "cut"} {
		for _, p := range grpPulls {
			t.Run(mode+"/"+p.name, func(t *testing.T) {
				g := newCloudGroup(t)
				g.gar.realmMode = mode
				cloudauthtest.FakeTokens(t, cloudauthtest.Options{})

				w := g.get(p.path)

				assertMemberCutTheWalk(t, g, w)
				hops := g.gar.recorded()
				require.Len(t, hops, 2, "the challenge probe and one realm request, nothing more: %+v", hops)
				assert.Empty(t, hops[0].auth, "the first request goes before the realm is known")
				assert.Equal(t, "/v2/token", hops[1].path)
				assert.Equal(t, basic, hops[1].auth, "no anonymous realm request")
			})
		}
	}
}
