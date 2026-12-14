package repoproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/logger"
)

// A path in an OCI proxy's remote_url means one of two things, and the URL
// alone does not say which.
//
// Artifactory's path method, Nexus /repository/<repo>/, another Nexspence, or
// nginx in front of a registry serve the whole Distribution API under the
// path: <remote_url>/v2/<name>/... — the path is in front of /v2/. That is how
// remote_url has always been read.
//
// Google Artifact Registry reads it the other way: the registry is the host,
// and the path is the start of every image name it holds —
// <host>/v2/<project>/<repo>/<name>/... A proxy of
// https://europe-docker.pkg.dev/project/repo asking for
// /project/repo/v2/<name>/... gets a web page, and the pull fails.
//
// So the first request that needs the upstream asks <remote_url>/v2/ once. A
// registry answer there means the path is in front of the API; anything else
// means the path may be the start of the image name — provisionally, until a
// manifest served under that layout confirms it. Meanwhile every request goes
// out as always first, so what is served today is still served the same way;
// a manifest served that way settles the path in front. The answer is
// remembered per remote_url for the life of the process.

// OCIPathMode is how an OCI proxy reads the path of its remote_url.
type OCIPathMode int

const (
	// OCIPathFront serves the API under the path: <remote_url>/v2/<name>/...,
	// as always.
	OCIPathFront OCIPathMode = iota
	// OCIPathPrefixProvisional may read the path as the start of the image
	// name, <host>/v2/<path>/<name>/..., until a manifest confirms it. Each
	// request goes out first as always, with the path in front, and only
	// when that is not served once more with the path as the start of the
	// image name, within OCIPathPrefixAttemptTimeout.
	OCIPathPrefixProvisional
	// OCIPathPrefixConfirmed reads the path as the start of the image name: a
	// manifest was served that way.
	OCIPathPrefixConfirmed
)

// Prefixed reports whether the path is read as the start of the image name.
func (m OCIPathMode) Prefixed() bool {
	return m == OCIPathPrefixProvisional || m == OCIPathPrefixConfirmed
}

func (m OCIPathMode) String() string {
	switch m {
	case OCIPathPrefixProvisional:
		return "prefix_provisional"
	case OCIPathPrefixConfirmed:
		return "prefix_confirmed"
	default:
		return "front"
	}
}

// maxOCIPathModes bounds what is remembered, the undecided remote_urls
// included. It is a cap on memory, not on correctness: a remote_url past it is
// still probed, its answer just not kept.
const maxOCIPathModes = 4096

// Seams for tests.
var (
	ociPathNow = time.Now
	// ociPathProbeTimeout bounds the probe, headers included.
	ociPathProbeTimeout = 10 * time.Second
	// ociPathRetryAfter is how long an undecided remote_url goes without a
	// new probe.
	ociPathRetryAfter = 30 * time.Second
)

type ociPathEntry struct {
	mode OCIPathMode
	// retryNoted records that the second attempt was logged for this
	// remote_url.
	retryNoted bool
	// timeoutNoted records that the second attempt's bound running out was
	// logged for this remote_url.
	timeoutNoted bool
}

// ociPathProbeCall is a probe in flight. Requests for the same remote_url wait
// for it instead of probing again.
type ociPathProbeCall struct {
	done chan struct{}
	mode OCIPathMode // Published by closing done; readers must wait first.
}

// ociPathMemory remembers the layout of each remote_url, keyed without its
// userinfo: two repositories with the same remote_url share it, and changing a
// credential does not probe again.
type ociPathMemory struct {
	mu     sync.Mutex
	modes  map[string]*ociPathEntry
	until  map[string]time.Time // undecided: no probe before then
	probes map[string]*ociPathProbeCall
}

var ociPaths = &ociPathMemory{
	modes:  map[string]*ociPathEntry{},
	until:  map[string]time.Time{},
	probes: map[string]*ociPathProbeCall{},
}

// OCIPathPrefix returns the path of an OCI proxy's remote_url, escaped and
// without its leading and trailing "/", and whether it can start a detection.
// It makes no request.
//
// A remote_url without a path, with a query or fragment, or whose path has an
// empty, "." or ".." segment in any spelling is used as it always was.
func OCIPathPrefix(repo *domain.Repository) (string, bool) {
	if repo == nil || repo.Type != domain.TypeProxy || !repo.Format.IsOCIRegistry() {
		return "", false
	}
	remote, err := RemoteURL(repo)
	if err != nil || strings.ContainsAny(remote, "?#") {
		return "", false
	}
	u, err := url.Parse(remote)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	escaped := u.EscapedPath()
	prefix := strings.Trim(escaped, "/")
	if prefix == "" {
		return "", false
	}
	if _, err := formats.CanonicalPath(strings.TrimSuffix(escaped, "/")); err != nil {
		return "", false
	}
	return prefix, true
}

// RootURL is remote's scheme, userinfo and host, without path, query or
// fragment: the base the image-name layout joins /v2/<path>/<name>/... to.
func RootURL(remote string) (string, error) {
	u, err := url.Parse(remote)
	if err != nil {
		return "", fmt.Errorf("invalid remote_url: %w", err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("remote_url has no host")
	}
	root := url.URL{Scheme: u.Scheme, User: u.User, Host: u.Host}
	return root.String(), nil
}

// pathModeKey is what a remote_url's layout is remembered under: scheme, host
// and escaped path, without userinfo or a default port.
func pathModeKey(remote string) (string, bool) {
	u, err := url.Parse(remote)
	if err != nil || u.Host == "" {
		return "", false
	}
	return strings.ToLower(u.Scheme) + "://" + NormalizedHost(u, "") + strings.TrimRight(u.EscapedPath(), "/"), true
}

// ResolveOCIPathMode returns how this proxy reads the path of its remote_url.
// Call it only right before a request leaves for the upstream: never for an
// answer served from the cache.
//
// Without a path that can start a detection it is OCIPathFront, without a
// request. Otherwise the remembered answer, or one probe per remote_url that
// every concurrent caller waits for. An undecided probe (a network error, a
// 5xx or 429, a redirect the client refuses, no answer in time) is
// OCIPathFront for that request, is not remembered, and is not repeated for
// ociPathRetryAfter.
func ResolveOCIPathMode(ctx context.Context, repo *domain.Repository) OCIPathMode {
	if _, ok := OCIPathPrefix(repo); !ok {
		return OCIPathFront
	}
	remote, err := RemoteURL(repo)
	if err != nil {
		return OCIPathFront
	}
	key, ok := pathModeKey(remote)
	if !ok {
		return OCIPathFront
	}
	now := ociPathNow
	call, owner := ociPaths.join(key, now())
	if call == nil {
		return ociPaths.remembered(key)
	}
	if owner {
		// The client and its timeout are read here, not in the probe's
		// goroutine, which may outlive this request.
		client := tokenRedirectClient(ClientFor(repo))
		limits := ociPathLimits{now: now, timeout: ociPathProbeTimeout, retryAfter: ociPathRetryAfter}
		go runOCIPathProbe(context.WithoutCancel(ctx), client, repo, remote, key, call, limits)
	}
	select {
	case <-call.done:
		return call.mode
	case <-ctx.Done():
		return OCIPathFront
	}
}

// join returns the probe in flight for key, starting one when there is none
// (owner is true then). A nil call means no probe is needed: the layout is
// remembered, or the remote_url is undecided and waits for its next probe.
func (m *ociPathMemory) join(key string, now time.Time) (call *ociPathProbeCall, owner bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.modes[key]; ok {
		return nil, false
	}
	if until, ok := m.until[key]; ok && now.Before(until) {
		return nil, false
	}
	if call, ok := m.probes[key]; ok {
		return call, false
	}
	call = &ociPathProbeCall{done: make(chan struct{})}
	m.probes[key] = call
	return call, true
}

// remembered is the remembered layout of key; OCIPathFront when there is none.
func (m *ociPathMemory) remembered(key string) OCIPathMode {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.modes[key]; ok {
		return e.mode
	}
	return OCIPathFront
}

// room reports whether one more key fits, pruning the undecided entries whose
// wait is over first. The caller holds m.mu.
func (m *ociPathMemory) room(now time.Time) bool {
	for key, until := range m.until {
		if !now.Before(until) {
			delete(m.until, key)
		}
	}
	return len(m.modes)+len(m.until) < maxOCIPathModes
}

// settle publishes a probe's outcome to its waiters and remembers it when
// there is room.
func (m *ociPathMemory) settle(key string, call *ociPathProbeCall, verdict ociPathVerdict, now time.Time, retryAfter time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.probes, key)
	delete(m.until, key)
	switch verdict {
	case ociPathVerdictFront:
		call.mode = OCIPathFront
	case ociPathVerdictPrefix:
		call.mode = OCIPathPrefixProvisional
	default:
		call.mode = OCIPathFront
		if m.room(now) {
			m.until[key] = now.Add(retryAfter)
		}
		close(call.done)
		return
	}
	if m.room(now) {
		m.modes[key] = &ociPathEntry{mode: call.mode}
	}
	close(call.done)
}

// ociPathLimits are the seams a probe runs with, read when it starts.
type ociPathLimits struct {
	now        func() time.Time
	timeout    time.Duration
	retryAfter time.Duration
}

// runOCIPathProbe probes remote, classifies the answer, logs it and publishes
// it. It always publishes, a panic included, so no waiter is left behind.
func runOCIPathProbe(ctx context.Context, client *http.Client, repo *domain.Repository, remote, key string,
	call *ociPathProbeCall, limits ociPathLimits,
) {
	verdict := ociPathVerdictIndeterminate
	defer func() {
		if r := recover(); r != nil {
			verdict = ociPathVerdictIndeterminate
			logOCIPath(ctx, repo, remote, "oci remote_url path probe failed", OCIPathFront, ociPathProbe{err: errors.New("probe panicked")}, true)
		}
		ociPaths.settle(key, call, verdict, limits.now(), limits.retryAfter)
	}()
	probeCtx, cancel := context.WithTimeout(ctx, limits.timeout)
	defer cancel()
	probe := probeOCIPath(probeCtx, client, repo, remote)
	verdict = classifyOCIPathProbe(probe.status, probe.header, probe.err)
	switch verdict {
	case ociPathVerdictFront:
		logOCIPath(ctx, repo, remote, "oci remote_url path is in front of the registry API", OCIPathFront, probe, false)
	case ociPathVerdictPrefix:
		logOCIPath(ctx, repo, remote, "oci remote_url path starts the image name", OCIPathPrefixProvisional, probe, false)
	default:
		logOCIPath(ctx, repo, remote, "oci remote_url path layout undecided; using it in front of the registry API", OCIPathFront, probe, true)
	}
}

type ociPathVerdict int

const (
	ociPathVerdictFront ociPathVerdict = iota
	ociPathVerdictPrefix
	ociPathVerdictIndeterminate
)

// ociPathProbe is what the probe learned: the final answer's status and
// headers, the host it came from when a redirect moved it, or the error.
type ociPathProbe struct {
	status    int
	header    http.Header
	finalHost string
	err       error
}

// probeOCIPath asks GET <remote>/v2/ with headers built from nothing: the
// proxy's User-Agent and its Basic credential, which client (a
// tokenRedirectClient) drops for good at the first hop to another host, port
// or scheme. It does not follow a Bearer challenge, and it closes the body
// unread, which frees the per-host request permit at once.
func probeOCIPath(ctx context.Context, client *http.Client, repo *domain.Repository, remote string) ociPathProbe {
	target, err := JoinURL(remote, "/v2")
	if err != nil {
		return ociPathProbe{err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target+"/", nil)
	if err != nil {
		return ociPathProbe{err: err}
	}
	req.Header.Set("User-Agent", "Nexspence/1.0 (proxy)")
	SetUpstreamAuth(req, repo)
	resp, err := client.Do(req)
	if err != nil {
		return ociPathProbe{err: err}
	}
	_ = resp.Body.Close()
	probe := ociPathProbe{status: resp.StatusCode, header: resp.Header}
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Host != req.URL.Host {
		probe.finalHost = resp.Request.URL.Host
	}
	return probe
}

// classifyOCIPathProbe applies the detection rule to the probe's final answer.
//
// A registry answer puts the path in front of the API: 200 or 401 with
// Docker-Distribution-API-Version, 401 with a Bearer or Basic challenge, or a
// 200 that is not HTML. A 5xx, a 429 or no answer at all decides nothing. Any
// other answer reads the path as the start of the image name.
func classifyOCIPathProbe(status int, header http.Header, err error) ociPathVerdict {
	if err != nil || status >= 500 || status == http.StatusTooManyRequests {
		return ociPathVerdictIndeterminate
	}
	apiVersion := header.Get("Docker-Distribution-API-Version") != ""
	switch status {
	case http.StatusOK:
		if apiVersion || !IsHTMLResponse(header) {
			return ociPathVerdictFront
		}
	case http.StatusUnauthorized:
		if apiVersion || registryChallenge(header) {
			return ociPathVerdictFront
		}
	}
	return ociPathVerdictPrefix
}

// registryChallenge reports a WWW-Authenticate challenge a registry sends:
// Bearer or Basic.
func registryChallenge(header http.Header) bool {
	for _, challenge := range header.Values("WWW-Authenticate") {
		scheme, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
		if strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "Basic") {
			return true
		}
	}
	return false
}

// ConfirmOCIPathPrefix records that a manifest was served with the path as the
// start of the image name. Only a provisional layout changes.
func ConfirmOCIPathPrefix(ctx context.Context, repo *domain.Repository) {
	transitionOCIPath(ctx, repo, OCIPathPrefixConfirmed, "oci remote_url path confirmed as the start of the image name")
}

// SettleOCIPathFront records that a manifest was served with the path in front
// of the API, today's request, while the image-name layout was provisional.
// Only a provisional layout changes.
func SettleOCIPathFront(ctx context.Context, repo *domain.Repository) {
	transitionOCIPath(ctx, repo, OCIPathFront, "oci remote_url path settled in front of the registry API")
}

func transitionOCIPath(ctx context.Context, repo *domain.Repository, to OCIPathMode, msg string) {
	remote, key, ok := ociPathKeyOf(repo)
	if !ok {
		return
	}
	ociPaths.mu.Lock()
	e, found := ociPaths.modes[key]
	changed := found && e.mode == OCIPathPrefixProvisional
	if changed {
		e.mode = to
	}
	ociPaths.mu.Unlock()
	if changed {
		logOCIPath(ctx, repo, remote, msg, to, ociPathProbe{}, false)
	}
}

// NoteOCIPathRetry logs, once per remote_url, that a request today's layout
// did not serve is tried again with the path as the start of the image name.
func NoteOCIPathRetry(ctx context.Context, repo *domain.Repository) {
	noteOCIPathOnce(ctx, repo, func(e *ociPathEntry) *bool { return &e.retryNoted },
		"oci remote_url path: today's request did not serve, trying the path as the start of the image name")
}

// NoteOCIPathPrefixTimeout logs, once per remote_url, that the attempt with
// the path as the start of the image name got no answer within
// OCIPathPrefixAttemptTimeout, so today's answer stands. It changes no layout.
func NoteOCIPathPrefixTimeout(ctx context.Context, repo *domain.Repository) {
	noteOCIPathOnce(ctx, repo, func(e *ociPathEntry) *bool { return &e.timeoutNoted },
		"oci remote_url path: no answer in time with the path as the start of the image name; today's answer stands")
}

// noteOCIPathOnce logs msg for a provisional layout once per remote_url, as
// flag of its entry records. A remote_url past the memory's cap is logged
// every time.
func noteOCIPathOnce(ctx context.Context, repo *domain.Repository, flag func(*ociPathEntry) *bool, msg string) {
	remote, key, ok := ociPathKeyOf(repo)
	if !ok {
		return
	}
	ociPaths.mu.Lock()
	if e, found := ociPaths.modes[key]; found {
		noted := flag(e)
		if *noted {
			ociPaths.mu.Unlock()
			return
		}
		*noted = true
	}
	ociPaths.mu.Unlock()
	logOCIPath(ctx, repo, remote, msg, OCIPathPrefixProvisional, ociPathProbe{}, false)
}

// ociPathPrefixAttemptTimeout bounds, while the image-name layout is
// provisional, how long its attempt waits for the answer's headers, its own
// token flow included. It is atomic so that a test lowering it does not race
// a request reading it.
var ociPathPrefixAttemptTimeout atomic.Int64

func init() { ociPathPrefixAttemptTimeout.Store(int64(5 * time.Second)) }

// OCIPathPrefixAttemptTimeout is how long the attempt with the path as the
// start of the image name waits for its answer while that layout is
// provisional. A confirmed layout has no bound of its own.
func OCIPathPrefixAttemptTimeout() time.Duration {
	return time.Duration(ociPathPrefixAttemptTimeout.Load())
}

// SetOCIPathPrefixAttemptTimeoutForTest sets OCIPathPrefixAttemptTimeout and
// returns what puts the previous value back. For tests only.
func SetOCIPathPrefixAttemptTimeoutForTest(d time.Duration) (restore func()) {
	prev := ociPathPrefixAttemptTimeout.Swap(int64(d))
	return func() { ociPathPrefixAttemptTimeout.Store(prev) }
}

// BoundAnswer bounds the wait for an answer, not the body that follows it.
// actx is canceled when limit runs out before answered is called; answered
// stops the clock once the request returned and reports whether it had run
// out. release cancels actx once the body is done with. A limit of zero or
// less bounds nothing: actx is ctx, and release leaves it alone.
func BoundAnswer(ctx context.Context, limit time.Duration) (actx context.Context, answered func() (expired bool), release func()) {
	if limit <= 0 {
		return ctx, func() bool { return false }, func() {}
	}
	actx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(limit, cancel)
	// Stop is false once the timer fired, or is firing: the bound ran out.
	answered = sync.OnceValue(func() bool { return !timer.Stop() })
	return actx, answered, cancel
}

func ociPathKeyOf(repo *domain.Repository) (remote, key string, ok bool) {
	if _, ok := OCIPathPrefix(repo); !ok {
		return "", "", false
	}
	remote, err := RemoteURL(repo)
	if err != nil {
		return "", "", false
	}
	key, ok = pathModeKey(remote)
	return remote, key, ok
}

// logOCIPath logs a detection event with the repository, scheme, host, path,
// layout and status, and the final host of a redirected probe. Never the URL
// itself, its userinfo or query, a Location, or a raw *url.Error.
func logOCIPath(ctx context.Context, repo *domain.Repository, remote, msg string, mode OCIPathMode, probe ociPathProbe, warn bool) {
	var scheme, host, path string
	if u, err := url.Parse(remote); err == nil {
		scheme, host, path = u.Scheme, u.Host, u.EscapedPath()
	}
	fields := []any{"repository", repo.Name, "scheme", scheme, "host", host, "path", path, "mode", mode.String()}
	if probe.status != 0 {
		fields = append(fields, "status", probe.status)
	}
	if probe.finalHost != "" {
		fields = append(fields, "final_host", probe.finalHost)
	}
	if probe.err != nil {
		err := probe.err
		// *url.Error repeats the full URL; its cause is what went wrong.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		fields = append(fields, "error", err.Error())
	}
	log := logger.WithTraceContext(ctx, proxyLogger())
	if warn {
		log.Warnw(msg, fields...)
		return
	}
	log.Infow(msg, fields...)
}

// RegistryShaped reports whether an upstream answer comes from a registry: a
// 401 with a Bearer or Basic challenge, or a JSON body that is an object with
// the Distribution "errors" array.
func RegistryShaped(status int, header http.Header, body []byte) bool {
	if status == http.StatusUnauthorized && registryChallenge(header) {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
		return false
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		return false
	}
	errs := bytes.TrimSpace(doc["errors"])
	return len(errs) > 0 && errs[0] == '['
}

// IsHTMLResponse reports an HTML answer: a web page, never a registry's.
func IsHTMLResponse(header http.Header) bool {
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		return false
	}
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

// HoldUpstreamResponse reads up to limit bytes of resp's body, closes it — the
// connection and the per-host permit go back while another attempt runs — and
// leaves the bytes read as the body. Content-Length follows what is kept.
func HoldUpstreamResponse(resp *http.Response, limit int64) []byte {
	if resp == nil || resp.Body == nil {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if resp.Header != nil && resp.Header.Get("Content-Length") != "" {
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return body
}
