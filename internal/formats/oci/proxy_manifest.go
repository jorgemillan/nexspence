package oci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A tag caches the last negotiated representation, not every possible Accept
// string. An incompatible request goes upstream with its own Accept; every
// representation already served remains independently addressable by digest.
// Both rows point to an immutable digest object. No writer overwrites a tag's
// blob key, so replacing the tag cannot mutate bytes pinned by an earlier pull.
// Existing tag objects are verified and copied to a pinned digest object before
// being served or replaced. No migration or process-local state is required.
func (h *Handler) proxyManifest(c *gin.Context, repo *domain.Repository, image, ref string) error {
	if strings.Contains(ref, ":") && (!validDigest(ref) || !strings.HasPrefix(ref, "sha256:")) {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID", "invalid manifest digest")
		return nil
	}
	if !proxyNameAllowed(c, repo, image) {
		dockerError(c, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return nil
	}
	ctx := c.Request.Context()
	// The upstream may know this image under another name — a Docker Hub
	// official image under "library/" (#757). The short name is tried first;
	// the "library/" form only when the upstream does not know it.
	upImage := resolveUpstreamImage(repo, image)
	var cached *domain.Asset
	var body *manifestBody
	var repairErr error
	loadCached := func(ctx context.Context) error {
		var err error
		cached, body, repairErr, err = h.loadCachedManifestForProxy(ctx, repo, image, ref)
		return err
	}
	var err error
	if strings.Contains(ref, ":") {
		// Digest aliases are immutable. A cache hit only reads their verified
		// content, so it does not need to serialize with tag refresh or replacement.
		err = loadCached(ctx)
	} else {
		err = h.withManifestLock(ctx, repo, image, ref, loadCached)
	}
	defer body.Close()
	if err != nil {
		return err
	}
	// Network verification must not retain an advisory-lock connection. The
	// layout of a remote_url path is only worked out now that the upstream is
	// needed; a provisional one is checked both ways and decided by neither.
	if repairErr != nil && !h.manifestAvailableUpstream(ctx, repo, resolveUpstreamRoute(ctx, repo, image, upImage), cached.ContentType, body) {
		return repairErr
	}
	compatible := cached != nil && acceptsManifest(manifestAccept(c), cached.ContentType)
	if cached != nil && strings.Contains(ref, ":") && !compatible {
		dockerError(c, http.StatusNotAcceptable, "MANIFEST_UNKNOWN", "manifest media type is not acceptable")
		return nil
	}
	if compatible && (strings.Contains(ref, ":") || (prefersCachedManifest(manifestAccept(c), cached.ContentType) && time.Since(cached.LastModified) <= repoproxy.MetadataMaxAge(repo))) {
		h.respondManifest(c, repo, image, ref, cached, body)
		return nil
	}
	hdr := http.Header{}
	hdr.Set("Accept", manifestAccept(c))
	if compatible && prefersCachedManifest(manifestAccept(c), cached.ContentType) && !cached.LastModified.IsZero() {
		hdr.Set("If-Modified-Since", cached.LastModified.UTC().Format(http.TimeFormat))
	}
	// The upstream may know this image under another name — a Docker Hub
	// official image under "library/" (#757) — or under the remote_url path
	// (resolveUpstreamRoute).
	fetched := h.fetchManifestUpstream(ctx, repo, image, ref, resolveUpstreamRoute(ctx, repo, image, upImage), hdr, compatible)
	defer fetched.close()
	if fetched.err != nil {
		repoproxy.DispatchProxyError(h.deps, repo.Name, manifestPath(image, ref), fetched.upPath, fetched.reported)
		if compatible {
			h.respondManifest(c, repo, image, ref, cached, body)
			return nil
		}
		return fmt.Errorf("fetch manifest: %w", fetched.reported)
	}
	resp := fetched.resp
	if resp.StatusCode == http.StatusNotModified && compatible {
		if err := h.withManifestLock(ctx, repo, image, ref, func(ctx context.Context) error {
			current, err := h.deps.Assets.GetByPath(ctx, repo.Name, manifestPath(image, ref))
			if err != nil {
				return err
			}
			// A concurrent tag replacement was not revalidated by this response.
			if current.SHA256 != cached.SHA256 || !current.LastModified.Equal(cached.LastModified) {
				return nil
			}
			return h.deps.Assets.TouchLastModified(ctx, current.ID)
		}); err != nil {
			// The verified bytes remain valid; leave freshness stale so the next
			// request can revalidate again if the timestamp update failed.
			repoproxy.LogCacheRefreshError(ctx, repo.Name, cached.Path, err)
		}
		h.respondManifest(c, repo, image, ref, cached, body)
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return h.manifestUpstreamStatus(c, repo, image, ref, fetched.statusPath, resp, cached, body, compatible)
	}
	if fetched.spoolErr != nil {
		return fetched.spoolErr
	}
	return h.storeFetchedManifest(ctx, c, repo, image, fetched.upImage, ref, fetched.body, fetched.ct)
}

// manifestFetch is one way of asking the upstream for a manifest, and its
// answer.
type manifestFetch struct {
	resp *http.Response
	// body and ct are the spooled, verified manifest of a 200.
	body *manifestBody
	ct   string
	// spoolErr is why a 200 cannot be served as this manifest: a web page,
	// a truncated or unparsable body, another digest.
	spoolErr error
	// err is a request that got no answer; reported is what the client and
	// the failure record are told about it.
	err, reported error
	// upImage is the name and layout that answered.
	upImage upstreamImage
	// upPath and statusPath are the upstream paths a failure is recorded
	// against: for remote_url's own layout, what they have always been.
	upPath, statusPath string
	// shaped reports a registry's answer (repoproxy.RegistryShaped).
	shaped bool
}

// served reports whether the answer serves the request: a verified manifest,
// or a 304 the cached copy can answer.
func (f *manifestFetch) served(compatible bool) bool {
	if f.err != nil {
		return false
	}
	if f.resp.StatusCode == http.StatusNotModified {
		return compatible
	}
	return f.resp.StatusCode == http.StatusOK && f.spoolErr == nil
}

func (f *manifestFetch) close() {
	f.body.Close()
}

// fetchManifestUpstream asks the upstream for the manifest the way route
// says. While the image-name layout is provisional and does not serve the
// request, today's request is tried once: the layout is confirmed by a
// manifest served the first way, and settled on today's by one served the
// second. When neither serves it, the registry's answer is preferred over one
// that is not; between two alike, today's — what the client always got. Each
// attempt is read and let go (manifestAttempt) before the next goes out.
func (h *Handler) fetchManifestUpstream(ctx context.Context, repo *domain.Repository, image, ref string,
	route upstreamImage, hdr http.Header, compatible bool,
) *manifestFetch {
	first := manifestAttempt(ctx, repo, image, ref, route, hdr)
	if route.retry == nil {
		return first
	}
	if first.served(compatible) {
		repoproxy.ConfirmOCIPathPrefix(ctx, repo)
		return first
	}
	repoproxy.NoteOCIPathRetry(ctx, repo)
	second := manifestAttempt(ctx, repo, image, ref, *route.retry, hdr)
	if second.served(compatible) {
		repoproxy.SettleOCIPathFront(ctx, repo)
		first.close()
		return second
	}
	if first.shaped && !second.shaped {
		second.close()
		return first
	}
	first.close()
	return second
}

// manifestAttempt asks the upstream for the manifest under form, through its
// own token flow, and verifies a 200.
func manifestAttempt(ctx context.Context, repo *domain.Repository, image, ref string, form upstreamImage, hdr http.Header) *manifestFetch {
	resp, used, err := fetchUpstreamForImage(ctx, repo, form, image, "/manifests/"+ref, "", hdr)
	used.retry = nil
	f := &manifestFetch{err: err, reported: err, upImage: used}
	if form.base == "" {
		f.upPath = "/v2/" + form.primary + "/manifests/" + ref
		f.statusPath = "/v2/" + image + "/manifests/" + ref
	} else {
		f.upPath = "/v2/" + used.primary + "/manifests/" + ref
		f.statusPath = f.upPath
		// *url.Error repeats the URL, userinfo included.
		var ue *url.Error
		if errors.As(err, &ue) {
			f.reported = ue.Err
		}
	}
	if err != nil {
		return f
	}
	// Every answer is read here and its connection let go: a 200 into the
	// spool, any other up to the bytes a client is ever relayed of it.
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		f.body, f.ct, f.spoolErr = spoolFetchedManifest(resp, ref)
		f.resp = resp
		return f
	}
	held, _ := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes))
	f.shaped = repoproxy.RegistryShaped(resp.StatusCode, resp.Header, held)
	kept := *resp
	kept.Body = io.NopCloser(bytes.NewReader(held))
	f.resp = &kept
	return f
}

func (h *Handler) loadCachedManifestForProxy(ctx context.Context, repo *domain.Repository, image, ref string) (*domain.Asset, *manifestBody, error, error) {
	cached, body, err := h.cachedManifest(ctx, repo.Name, manifestPath(image, ref), true)
	if err != nil || cached == nil || strings.Contains(ref, ":") {
		return cached, body, nil, err
	}
	_, repairErr := h.persistManifest(ctx, repo, image, ref, cached.ContentType, body, cached)
	return cached, body, repairErr, nil
}

func (h *Handler) withManifestLock(ctx context.Context, repo *domain.Repository, image, ref string, fn func(context.Context) error) error {
	return h.deps.Assets.WithBlobKeyLock(ctx, "oci:manifest:"+repo.Name+":"+manifestPath(image, ref), fn)
}

// spoolFetchedManifest reads and verifies the manifest of a 200: whole, a
// manifest (never a web page), and the digest asked for. A body that fails is
// closed.
func spoolFetchedManifest(resp *http.Response, ref string) (*manifestBody, string, error) {
	body, err := spoolManifest(resp.Body)
	if err != nil {
		return nil, "", err
	}
	if resp.ContentLength >= 0 && resp.ContentLength != body.size {
		body.Close()
		return nil, "", fmt.Errorf("truncated manifest response")
	}
	ct, err := body.contentType(resp.Header.Get("Content-Type"))
	if err != nil {
		body.Close()
		return nil, "", err
	}
	if strings.Contains(ref, ":") && ref != "sha256:"+body.sha256 {
		body.Close()
		return nil, "", fmt.Errorf("upstream manifest does not match requested digest")
	}
	return body, ct, nil
}

// storeFetchedManifest caches a verified upstream manifest and serves it.
func (h *Handler) storeFetchedManifest(ctx context.Context, c *gin.Context, repo *domain.Repository, image string, upImage upstreamImage,
	ref string, body *manifestBody, ct string,
) error {
	if !acceptsManifest(manifestAccept(c), ct) {
		dockerError(c, http.StatusNotAcceptable, "MANIFEST_UNKNOWN", "upstream manifest media type is not acceptable")
		return nil
	}
	var asset *domain.Asset
	storeErr := h.withManifestLock(ctx, repo, image, ref, func(ctx context.Context) error {
		// Another instance may have filled or repaired the tag during the fetch.
		// Pin its current bytes before replacing it, never the earlier snapshot.
		if !strings.Contains(ref, ":") {
			current, held, err := h.cachedManifest(ctx, repo.Name, manifestPath(image, ref), true)
			if err != nil {
				return err
			}
			defer held.Close()
			if current != nil {
				if _, err := h.persistManifest(ctx, repo, image, ref, current.ContentType, held, current); err != nil {
					return err
				}
			}
		}
		var err error
		asset, err = h.persistManifest(ctx, repo, image, ref, ct, body, nil)
		return err
	})
	if storeErr != nil {
		// Preserve proxy pass-through at full quota, but only if these exact bytes
		// can be fetched by digest upstream. A tag-only variant must be persisted
		// before acknowledging it, or the client's next request would fail.
		if !h.manifestAvailableUpstream(ctx, repo, upImage, ct, body) {
			return fmt.Errorf("persist manifest: %w", storeErr)
		}
		asset = &domain.Asset{ContentType: ct, SHA256: body.sha256, SizeBytes: body.size}
	}
	h.respondManifest(c, repo, image, ref, asset, body)
	return nil
}

// manifestAvailableUpstream reports whether the upstream still serves exactly
// these bytes for this image. The name the upstream knows the image under is
// tried first, and the fallback name — the "library/" form of a Docker Hub
// official image (#757) — only when the upstream does not know the first.
// A provisional image-name layout is followed by today's request; neither
// decides the layout.
func (h *Handler) manifestAvailableUpstream(ctx context.Context, repo *domain.Repository, upImage upstreamImage, ct string, body *manifestBody) bool {
	ref := "sha256:" + body.sha256
	if h.manifestMatchesUpstream(ctx, repo, upImage.base, upImage.primary, ref, ct, body) {
		return true
	}
	if upImage.fallback != "" && h.manifestMatchesUpstream(ctx, repo, upImage.base, upImage.fallback, ref, ct, body) {
		return true
	}
	if upImage.retry == nil {
		return false
	}
	return h.manifestAvailableUpstream(ctx, repo, *upImage.retry, ct, body)
}

// manifestMatchesUpstream reports whether the upstream serves exactly these
// bytes for the image under the given name, joined to base (empty is
// remote_url).
func (h *Handler) manifestMatchesUpstream(ctx context.Context, repo *domain.Repository, base, image, ref, ct string, body *manifestBody) bool {
	resp, err := repoproxy.FetchUpstreamOnceAt(ctx, repo, base, "/v2/"+image+"/manifests/"+ref, "", http.Header{"Accept": []string{ct}})
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	original, err := spoolManifest(resp.Body)
	if err != nil {
		return false
	}
	defer original.Close()
	if original.sha256 != body.sha256 || original.size != body.size {
		return false
	}
	actual, err := original.contentType(resp.Header.Get("Content-Type"))
	return err == nil && actual == ct
}

func (h *Handler) respondManifest(c *gin.Context, repo *domain.Repository, image, ref string, asset *domain.Asset, body *manifestBody) {
	// Recheck after selecting and registering: a newly created digest alias must
	// inherit the tag's scan gate, including a stricter group policy.
	if !h.pullGateAllows(c, repo, image, ref) || !h.pullGateAllows(c, repo, image, "sha256:"+asset.SHA256) {
		return
	}
	c.Header("Vary", "Accept")
	c.Header("Docker-Content-Digest", "sha256:"+asset.SHA256)
	c.Header("Docker-Distribution-API-Version", "registry/2.0")
	c.Header("Content-Type", asset.ContentType)
	c.Header("Content-Length", strconv.FormatInt(body.size, 10))
	etag := `"sha256:` + asset.SHA256 + `"`
	c.Header("ETag", etag)
	c.Header("X-Checksum-Sha256", asset.SHA256)
	if asset.SHA1 != "" {
		c.Header("X-Checksum-Sha1", asset.SHA1)
	}
	if asset.MD5 != "" {
		c.Header("X-Checksum-Md5", asset.MD5)
	}
	for _, candidate := range strings.Split(strings.Join(c.Request.Header.Values("If-None-Match"), ","), ",") {
		if strings.TrimSpace(candidate) == "*" || strings.TrimPrefix(strings.TrimSpace(candidate), "W/") == etag {
			c.Writer.Header().Del("Content-Length")
			c.Status(http.StatusNotModified)
			return
		}
	}
	if c.Request.Method == http.MethodHead {
		c.Status(http.StatusOK)
		return
	}
	if asset.ID != "" && h.deps.Downloads != nil {
		h.deps.Downloads.Add(asset.ID)
	}
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, body.reader())
}

func (h *Handler) manifestUpstreamStatus(c *gin.Context, repo *domain.Repository, image, ref, upPath string, resp *http.Response, cached *domain.Asset, body *manifestBody, compatible bool) error {
	if compatible {
		repoproxy.DispatchProxyError(h.deps, repo.Name, manifestPath(image, ref), upPath, fmt.Errorf("manifest upstream status %d", resp.StatusCode))
		h.respondManifest(c, repo, image, ref, cached, body)
		return nil
	}
	// Bound error bodies too; never relay an upstream success without bytes.
	if resp.StatusCode == http.StatusNotModified || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return fmt.Errorf("unexpected manifest upstream status %d", resp.StatusCode)
	}
	if challenge := resp.Header.Get("WWW-Authenticate"); challenge != "" {
		c.Header("WWW-Authenticate", challenge)
	}
	c.Status(resp.StatusCode)
	if c.Request.Method != http.MethodHead {
		_, _ = io.Copy(c.Writer, io.LimitReader(resp.Body, maxManifestBytes))
	}
	return nil
}
