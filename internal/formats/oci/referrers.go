package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/repository"
)

// mediaTypeImageIndex is the media type of the referrers response document.
const mediaTypeImageIndex = "application/vnd.oci.image.index.v1+json"

// descriptor is one entry of the referrers image index.
type descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// imageIndex is the referrers response document.
type imageIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Manifests     []descriptor `json:"manifests"`
}

// handleReferrers answers GET /v2/{name}/referrers/{digest} with an image index
// of every manifest whose subject is that digest. An unknown digest yields an
// empty index rather than a 404: clients read "no referrers" from the empty
// list, and a 404 would read as "this registry has no referrers API".
func (h *Handler) handleReferrers(c *gin.Context, repoName, imageName, subjectDigest string) {
	if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
		c.Status(http.StatusMethodNotAllowed)
		return
	}
	// A digest that is not a digest is a client mistake, and the client is told
	// so. Answering the usual empty index would report a typo'd or truncated
	// digest as "this image has no signatures" — the reading this endpoint exists
	// to avoid producing by accident. Checked before the proxy branch: there is
	// nothing to ask an upstream about either.
	if !validDigest(subjectDigest) {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID",
			fmt.Sprintf("%q is not a valid digest: expected <algorithm>:<hex>, e.g. sha256 followed by 64 "+
				"lowercase hex characters", subjectDigest))
		return
	}
	ctx := c.Request.Context()

	// A proxy repository answers from upstream. Its cache holds only the
	// referring manifests that happen to have been pulled through it, so the
	// local query would under-report — and an under-reported index reads to a
	// signature checker as "this image is unsigned".
	//
	// A lookup that fails is therefore not the same as one that finds nothing:
	// swallowing the error would leave repo nil, skip the proxy branch and answer
	// a proxy's request from its cache without ever touching the network. Only a
	// genuine absence falls through to the local query.
	repo, err := h.deps.Repos.Get(ctx, repoName)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		dockerError(c, http.StatusBadGateway, "UNKNOWN",
			fmt.Sprintf("could not determine whether repository %q is a proxy, so its referrers cannot be listed: %v",
				repoName, err))
		return
	}
	if repo != nil && repo.Type == domain.TypeProxy {
		h.proxyReferrers(c, repo, imageName, subjectDigest)
		return
	}

	index := newIndex()
	filter := c.Query("artifactType")

	comps, err := h.deps.Components.ListOCIReferrers(ctx, []string{repoName}, imageName, subjectDigest)
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", err.Error())
		return
	}

	seen := make(map[string]struct{}, len(comps))
	for _, comp := range comps {
		desc, ok, err := h.descriptorOf(ctx, repoName, imageName, comp)
		if err != nil {
			// A referrer we failed to look up is not a referrer that is not there.
			// Dropping it and still answering 200 would hand the client a short
			// index — the same under-report the proxy path refuses to produce.
			dockerError(c, http.StatusBadGateway, "UNKNOWN", fmt.Sprintf(
				"could not read the manifest behind referrer %s:%s, so the referrers index for %q would be "+
					"incomplete: %v", comp.Name, comp.Version, subjectDigest, err))
			return
		}
		if !ok {
			continue
		}
		// A referrer pushed by tag has both a tag component and a digest-alias
		// component; both name the same manifest, so list it once. Recorded
		// before the filter runs, so which copy is seen first cannot decide
		// whether the other one slips through.
		if _, dup := seen[desc.Digest]; dup {
			continue
		}
		seen[desc.Digest] = struct{}{}
		if filter != "" && desc.ArtifactType != filter {
			continue
		}
		index.Manifests = append(index.Manifests, desc)
	}

	if filter != "" {
		c.Header("OCI-Filters-Applied", "artifactType")
	}
	// Set before c.JSON, which only fills in application/json when no
	// Content-Type is present yet.
	c.Header("Content-Type", mediaTypeImageIndex)
	c.JSON(http.StatusOK, index)
}

// proxyReferrers forwards the request upstream. An empty index is reserved for
// the answers that genuinely mean "this registry holds no referrers information
// for that subject" — 404, 405 and 501, i.e. an upstream with no referrers API.
// Every other outcome, from an unreachable host to a 500 to a 200 whose body is
// not an index, is a failure to look, and a failure to look must never be
// reported as an absence: a policy gate reads an empty index as "unsigned".
func (h *Handler) proxyReferrers(c *gin.Context, repo *domain.Repository, imageName, subjectDigest string) {
	if !proxyNameAllowed(c, repo, imageName) {
		dockerError(c, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	ctx := c.Request.Context()
	// The upstream may know this image under another name — a Docker Hub
	// official image under "library/" (#757) — or under the remote_url path
	// (resolveUpstreamRoute).
	route := resolveUpstreamRoute(ctx, repo, imageName, resolveUpstreamImage(repo, imageName))
	// What the failure record names is the path on THIS side, as every other
	// DispatchProxyError caller does; the upstream side travels in the separate
	// upstream argument.
	repoPath := referrersPath(imageName, subjectDigest)
	// The query goes as its own argument: JoinURL escapes everything it is given
	// as a path, so a "?" glued on would reach upstream as %3F and the
	// artifactType filter would silently never be applied.
	//
	// Only artifactType is forwarded; the client's pagination is dropped. See
	// upstreamQuery.
	query := upstreamQuery(c)
	if route.today == nil {
		h.relayReferrers(c, repo, repoPath, referrersAttempt(ctx, repo, imageName, subjectDigest, query, route, false, 0))
		return
	}
	// The image-name layout is provisional: today's request goes first, and
	// what it lists is the answer. Otherwise the image-name layout is asked
	// once, within its bound, and decides no layout (R13). Its index is the
	// answer; its registry answer (a 404 that may only mean "not under this
	// name") wins only over today's answer that is no registry's and no
	// failure to look — GAR's web page. When today's request fails to look,
	// its failure is the answer, as without the image-name layout: a
	// registry's 404 there must not turn it into an empty index (I3).
	today := referrersAttempt(ctx, repo, imageName, subjectDigest, query, *route.today, true, 0)
	got := today
	if !today.served() {
		repoproxy.NoteOCIPathRetry(ctx, repo)
		prefixed := referrersAttempt(ctx, repo, imageName, subjectDigest, query, route, true, repoproxy.OCIPathPrefixAttemptTimeout())
		if prefixed.expired {
			repoproxy.NoteOCIPathPrefixTimeout(ctx, repo)
		}
		if prefixed.served() || (prefixed.shaped && !today.shaped && !today.failedToLook()) {
			got = prefixed
		}
	}
	h.relayReferrers(c, repo, repoPath, got)
}

// referrersFetch is one way of asking the upstream for the referrers, and its
// answer, read.
type referrersFetch struct {
	resp *http.Response
	// body is the first maxReferrersBytes+1 bytes of a 200; readErr is why it
	// could not be read whole.
	body    []byte
	readErr error
	// err is a request that got no answer; reported is what the client and
	// the failure record are told about it.
	err, reported error
	// upstream is the URL a failure is recorded against.
	upstream string
	// shaped reports a registry's answer (repoproxy.RegistryShaped).
	shaped bool
	// expired reports an attempt whose bound ran out before its answer: no
	// answer, and no registry's.
	expired bool
}

// served reports whether the answer lists the referrers.
func (f *referrersFetch) served() bool {
	return f.err == nil && f.resp.StatusCode == http.StatusOK && f.readErr == nil &&
		len(f.body) <= maxReferrersBytes && looksLikeIndex(f.body)
}

// failedToLook reports an answer that says nothing about the subject: no
// answer at all, a status that is not 200 nor one of an upstream without a
// referrers API (404, 405, 501), or a 200 that could not be read whole. A 200
// that is no image index is not one of them: no registry gave it.
func (f *referrersFetch) failedToLook() bool {
	if f.err != nil {
		return true
	}
	switch f.resp.StatusCode {
	case http.StatusOK:
		return f.readErr != nil || len(f.body) > maxReferrersBytes
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return false
	default:
		return true
	}
}

// referrersAttempt asks the upstream for the referrers under form, and reads
// the answer: a 200 whole (up to the size limit), any other only when judge
// asks whether it comes from a registry. A positive limit bounds the wait for
// the answer, token flow included, but not the read of its body. An attempt
// in the image-name layout reports its failures without remote_url's userinfo
// or the raw *url.Error, and names the URL it ended at without its query or
// fragment.
func referrersAttempt(ctx context.Context, repo *domain.Repository, imageName, subjectDigest, query string,
	form upstreamImage, judge bool, limit time.Duration,
) *referrersFetch {
	hdr := http.Header{"Accept": []string{mediaTypeImageIndex}}
	actx, answered, release := repoproxy.BoundAnswer(ctx, limit)
	defer release()
	resp, _, err := fetchUpstreamForImage(actx, repo, form, imageName, "/referrers/"+subjectDigest, query, hdr)
	if answered() {
		if resp != nil {
			_ = resp.Body.Close()
		}
		resp, err = nil, errNoUpstreamAnswerInTime
	}
	f := &referrersFetch{err: err, reported: err, expired: errors.Is(err, errNoUpstreamAnswerInTime)}
	if err != nil {
		var ue *url.Error
		if form.base != "" && errors.As(err, &ue) {
			f.reported = ue.Err
		}
		return f
	}
	defer func() { _ = resp.Body.Close() }()
	f.resp = resp
	f.upstream = upstreamURLOf(resp)
	if form.base != "" {
		// The URL the request ended at, after any redirect: a signed storage
		// URL carries its signature in the query.
		if u, perr := url.Parse(f.upstream); perr == nil {
			u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
			f.upstream = u.String()
		}
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		f.body, f.readErr = io.ReadAll(io.LimitReader(resp.Body, maxReferrersBytes+1))
	case judge:
		head, _ := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes))
		f.shaped = repoproxy.RegistryShaped(resp.StatusCode, resp.Header, head)
	}
	return f
}

// relayReferrers answers the client from the upstream's answer. An empty index
// is reserved for the answers that genuinely mean "this registry holds no
// referrers information for that subject" — 404, 405 and 501, i.e. an upstream
// with no referrers API. Every other outcome is a failure to look, and a
// failure to look must never be reported as an absence.
func (h *Handler) relayReferrers(c *gin.Context, repo *domain.Repository, repoPath string, got *referrersFetch) {
	if got.err != nil {
		// No response at all: DNS failure, refused connection, TLS error, timeout,
		// the SSRF guard, or a proxy_config that cannot even produce a URL. The
		// upstream URL is unknown here, so the record carries the path alone.
		h.upstreamUnusable(c, repo, repoPath, "", "UNKNOWN",
			fmt.Sprintf("could not reach the upstream registry to list referrers: %v", got.reported))
		return
	}
	resp := got.resp
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		// The upstream has no referrers API. That is a fact about the registry
		// which a client can act on, and the only one that justifies an empty
		// index: we did reach the registry and it has nothing to tell us.
		emptyIndex(c)
		return
	case http.StatusUnauthorized, http.StatusForbidden:
		// "I could not check" is not "there is nothing to check". Collapsing an
		// upstream refusal into an empty index would let a policy gate read a
		// proxy's missing or rejected credentials as proof that an image is
		// unsigned — the one direction this endpoint must never fail in.
		h.upstreamRefused(c, repo, repoPath, got.upstream, resp.StatusCode)
		return
	default:
		code := "UNKNOWN"
		if resp.StatusCode == http.StatusTooManyRequests {
			code = "TOOMANYREQUESTS"
		}
		h.upstreamUnusable(c, repo, repoPath, got.upstream, code, fmt.Sprintf(
			"upstream registry answered the referrers request with %d %s: proxy repository %q could not list "+
				"referrers, so this is an upstream failure and not an absence of referrers",
			resp.StatusCode, http.StatusText(resp.StatusCode), repo.Name))
		return
	}

	if got.readErr != nil {
		// A body that died mid-read is a truncated list, which can only ever
		// under-report — the same direction as the size cap below.
		h.upstreamUnusable(c, repo, repoPath, got.upstream, "UNKNOWN", fmt.Sprintf(
			"upstream referrers index for %q could not be read whole: %v", repo.Name, got.readErr))
		return
	}
	body := got.body
	if len(body) > maxReferrersBytes {
		// A list too large to read whole can only ever under-report referrers, so
		// it is an error for the same reason a refusal is.
		h.upstreamUnusable(c, repo, repoPath, got.upstream, "TOOBIG", fmt.Sprintf(
			"upstream referrers index for %q exceeds the %d byte limit and cannot be served complete",
			repo.Name, maxReferrersBytes))
		return
	}
	if !looksLikeIndex(body) {
		// A 200 carrying an error page or a captive portal's HTML means we never
		// reached a registry, so we learned nothing about this subject.
		h.upstreamUnusable(c, repo, repoPath, got.upstream, "UNKNOWN", fmt.Sprintf(
			"upstream answered the referrers request for %q with 200 but the body is not an image index, "+
				"so no registry was reached", repo.Name))
		return
	}
	if applied := resp.Header.Get("OCI-Filters-Applied"); applied != "" {
		c.Header("OCI-Filters-Applied", applied)
	}
	// The upstream's Link header is deliberately not copied: it points at a
	// continuation this endpoint cannot serve, since upstreamQuery has already
	// asked for the whole list.
	c.Data(http.StatusOK, mediaTypeImageIndex, body)
}

// upstreamQuery is the client's query as it should reach the upstream: the
// artifactType filter and nothing else.
//
// The spec's "n" and "last" are dropped on purpose. Honoring pagination would
// mean relaying the upstream's Link: <...>; rel="next" continuation, which this
// endpoint does not implement — so a forwarded "n" would fetch page one from a
// paginating upstream and the client would read a truncated list as the
// complete one. Dropping the two parameters makes the upstream answer in full,
// which is the only answer this endpoint can pass through honestly.
func upstreamQuery(c *gin.Context) string {
	artifactType := c.Query("artifactType")
	if artifactType == "" {
		return ""
	}
	return url.Values{"artifactType": []string{artifactType}}.Encode()
}

// upstreamRefused relays a 401/403 from upstream as a 502 in the OCI error shape.
func (h *Handler) upstreamRefused(c *gin.Context, repo *domain.Repository, repoPath, upstream string, status int) {
	code := "UNAUTHORIZED"
	if status == http.StatusForbidden {
		code = "DENIED"
	}
	h.upstreamUnusable(c, repo, repoPath, upstream, code, fmt.Sprintf(
		"upstream registry refused the referrers request with %d %s: proxy repository %q could not list referrers, "+
			"so this is a credentials problem on the proxy and not an absence of referrers",
		status, http.StatusText(status), repo.Name))
}

// upstreamUnusable answers 502 in the OCI error shape and records the failure on
// the proxy-error bus. formats.Deps carries no logger — the webhook bus is the
// reporting channel repoproxy already uses for a failed upstream fetch, so an
// operator sees this the same way.
//
// repoPath is the repository-relative path, the side every other
// DispatchProxyError caller reports; upstream is the URL actually requested.
func (h *Handler) upstreamUnusable(c *gin.Context, repo *domain.Repository, repoPath, upstream, code, msg string) {
	repoproxy.DispatchProxyError(h.deps, repo.Name, repoPath, upstream, errors.New(msg))
	dockerError(c, http.StatusBadGateway, code, msg)
}

// upstreamURLOf reports the URL actually requested, for the error record. The
// client fills in Response.Request, but a nil guard keeps a doubled transport
// from turning a reporting path into a panic.
func upstreamURLOf(resp *http.Response) string {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return ""
	}
	return resp.Request.URL.String()
}

// digestHexLen is the encoded length each accepted digest algorithm produces.
// sha256 is what this registry computes and stores; sha512 is admitted because
// the browse layer already treats a "sha512:" version as a digest, and rejecting
// a well-formed one here would turn a spec-conformant client's request into a
// 400. Nothing wider is accepted: the point of the check is to catch a mistyped
// or truncated digest, and an open-ended algorithm list catches nothing.
var digestHexLen = map[string]int{"sha256": 64, "sha512": 128}

// validDigest reports whether s has the shape <algorithm>:<hex>. The encoded
// part must be lowercase hex of the algorithm's exact length — the OCI spec's
// grammar, and what makes a truncated or mistyped digest visible.
func validDigest(s string) bool {
	algo, hex, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	want, known := digestHexLen[algo]
	if !known || len(hex) != want {
		return false
	}
	for i := 0; i < len(hex); i++ {
		ch := hex[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// looksLikeIndex reports whether the upstream body is at least shaped like an
// image index. The body is passed through byte for byte rather than re-encoded —
// re-encoding through the local structs would drop spec fields this package does
// not model (platform, urls, subject, top-level annotations) and corrupt valid
// answers. So the check is deliberately shallow: it exists to stop a captive
// portal's HTML, or an error document served with a 200, from being handed to a
// client under an image-index content type.
func looksLikeIndex(body []byte) bool {
	var probe struct {
		Manifests []json.RawMessage `json:"manifests"`
	}
	return json.Unmarshal(body, &probe) == nil && probe.Manifests != nil
}

// newIndex is a referrers index with no entries. Manifests is non-nil so an
// empty result serializes as [] and not null: a null breaks clients that range
// over the list.
func newIndex() imageIndex {
	return imageIndex{SchemaVersion: 2, MediaType: mediaTypeImageIndex, Manifests: []descriptor{}}
}

// emptyIndex answers with a well-formed index carrying no referrers.
func emptyIndex(c *gin.Context) {
	// Set before c.JSON, which only fills in application/json when no
	// Content-Type is present yet.
	c.Header("Content-Type", mediaTypeImageIndex)
	c.JSON(http.StatusOK, newIndex())
}

// descriptorOf renders one referring component as an index entry. The digest and
// size come from the stored manifest asset, the rest from the metadata phase 1
// recorded on the component.
//
// The two ways this can fail are deliberately not the same. ok is false when the
// asset is genuinely absent — a component that outlived its manifest, which has
// nothing to name in the index and is skipped. A non-nil error means the lookup
// itself failed, and the caller must fail the whole request rather than serve a
// short index: a missing entry reads to a signature checker as "not signed".
func (h *Handler) descriptorOf(ctx context.Context, repoName, imageName string, comp domain.Component) (descriptor, bool, error) {
	asset, err := h.deps.Assets.GetByPath(ctx, repoName, manifestPath(imageName, comp.Version))
	if errors.Is(err, repository.ErrNotFound) {
		return descriptor{}, false, nil
	}
	if err != nil {
		return descriptor{}, false, err
	}
	if asset == nil || asset.SHA256 == "" {
		return descriptor{}, false, nil
	}
	mediaType, _ := comp.Extra[extraMediaTypeKey].(string)
	if mediaType == "" {
		mediaType = asset.ContentType
	}
	artifactType, _ := comp.Extra[extraArtifactTypeKey].(string)
	return descriptor{
		MediaType:    mediaType,
		Digest:       "sha256:" + asset.SHA256,
		Size:         asset.SizeBytes,
		ArtifactType: artifactType,
		Annotations:  annotationsOf(comp),
	}, true, nil
}

// annotationsOf converts the stored annotation map back to string values.
func annotationsOf(comp domain.Component) map[string]string {
	raw, _ := comp.Extra[extraAnnotationsKey].(map[string]any)
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
