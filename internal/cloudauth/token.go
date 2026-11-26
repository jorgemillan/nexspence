package cloudauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/sync/singleflight"
)

const (
	// ProviderGCP names the Google Cloud provider in logs and config.
	ProviderGCP = "gcp"
	// ScopeCloudPlatform is the only scope the GCP token is requested with.
	ScopeCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
)

const (
	// fetchTimeout bounds a token fetch as every caller sees it, however long
	// the metadata server or STS takes to answer.
	fetchTimeout = 5 * time.Second
	// negativeTTL is how long a failed fetch is remembered: callers fail fast
	// instead of each waiting on a broken identity.
	negativeTTL = 5 * time.Second
	// probeTimeout bounds the check for a metadata server when no credentials
	// file is present and GCE_METADATA_HOST is unset.
	probeTimeout = 1 * time.Second
	// renewMargin is how long before expiry a cached token is replaced. It
	// stays under oauth2's own 10 s expiryDelta, so a token source that still
	// holds the old token is never asked once per request during the window.
	renewMargin = 5 * time.Second

	adcFileEnv       = "GOOGLE_APPLICATION_CREDENTIALS"
	metadataHostEnv  = "GCE_METADATA_HOST"
	metadataProbeURL = "http://169.254.169.254"
)

// ErrUnavailable is the only error Token returns. What went wrong — no ADC,
// an STS refusal, a metadata server that hangs — goes to the log; the error
// carries nothing a response could leak.
var ErrUnavailable = errors.New("cloud credentials unavailable")

var (
	errNoADC        = errors.New("no Application Default Credentials: no credentials file, no gcloud credentials and no metadata server")
	errLate         = errors.New("token arrived after the fetch timeout and was discarded")
	errEmptyToken   = errors.New("token source returned an empty access token")
	errMetadataJSON = errors.New("metadata server returned an incomplete token")
)

// fetchFunc returns a fresh token. ctx bounds it where the source allows.
type fetchFunc func(ctx context.Context) (*oauth2.Token, error)

// provider caches one provider+scope token. A positive answer is kept until
// shortly before it expires, a failure for negativeTTL. Concurrent callers
// share one fetch, and each stops waiting after fetchTimeout.
type provider struct {
	name  string
	scope string

	now          func() time.Time
	fetchTimeout time.Duration
	negativeTTL  time.Duration
	probeTimeout time.Duration
	probeURL     string
	// afterMiss, when set, runs after a cache miss and before joining the
	// flight. Tests use it to hold a caller in that window.
	afterMiss func()

	group singleflight.Group

	mu        sync.Mutex
	gen       uint64    // bumped by reset; a fetch from an older generation is dropped
	source    fetchFunc // resolved ADC source, kept once found
	override  fetchFunc // installed by SetTokenSourceForTest
	tok       *oauth2.Token
	renewAt   time.Time
	failUntil time.Time
}

func newProvider(name, scope string) *provider {
	return &provider{
		name:         name,
		scope:        scope,
		now:          time.Now,
		fetchTimeout: fetchTimeout,
		negativeTTL:  negativeTTL,
		probeTimeout: probeTimeout,
		probeURL:     metadataProbeURL,
	}
}

var gcp = newProvider(ProviderGCP, ScopeCloudPlatform)

// Token returns a Google access token for ScopeCloudPlatform from the
// process's Application Default Credentials. The first call resolves them, in
// ADC order: GOOGLE_APPLICATION_CREDENTIALS, the gcloud credentials file, the
// metadata server. Nothing is resolved or fetched before that call.
//
// The token is cached until shortly before it expires, and concurrent callers
// share one fetch. A caller waits at most 5 s; a failure is remembered for 5 s
// and then retried. Every failure is ErrUnavailable.
func Token(ctx context.Context) (string, error) {
	return gcp.token(ctx)
}

func (p *provider) token(ctx context.Context) (string, error) {
	now := p.now()
	p.mu.Lock()
	if p.tok != nil && now.Before(p.renewAt) {
		tok := p.tok.AccessToken
		p.mu.Unlock()
		return tok, nil
	}
	if now.Before(p.failUntil) {
		p.mu.Unlock()
		return "", ErrUnavailable
	}
	gen := p.gen
	p.mu.Unlock()
	if p.afterMiss != nil {
		p.afterMiss()
	}

	ch := p.group.DoChan(fmt.Sprintf("%s\x00%s\x00%d", p.name, p.scope, gen), func() (any, error) {
		return p.obtain(gen)
	})
	timer := time.NewTimer(p.fetchTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		tok, _ := res.Val.(string)
		if res.Err != nil || tok == "" {
			p.markFailed(gen)
			return "", ErrUnavailable
		}
		return tok, nil
	case <-timer.C:
		// The fetch may still finish; obtain drops a result that late.
		p.markFailed(gen)
		return "", ErrUnavailable
	case <-ctx.Done():
		return "", ErrUnavailable
	}
}

func (p *provider) markFailed(gen uint64) {
	until := p.now().Add(p.negativeTTL)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen == gen && until.After(p.failUntil) {
		p.failUntil = until
	}
}

// obtain runs once per fetch, shared by every caller waiting on it. It logs
// the cause of a failure once; the callers only see ErrUnavailable. A result
// that arrives after fetchTimeout is dropped: the callers have already been
// told the token is unavailable.
func (p *provider) obtain(gen uint64) (any, error) {
	// A caller that missed the cache may only join after the previous flight
	// has ended and stored its answer: use that answer instead of fetching
	// again.
	if tok, found, err := p.storedAnswer(gen); found {
		if err != nil {
			return nil, err
		}
		return tok, nil
	}

	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), p.fetchTimeout)
	defer cancel()

	tok, err := p.fetch(ctx)
	if err == nil && (tok == nil || tok.AccessToken == "") {
		err = errEmptyToken
	}
	late := time.Since(started) >= p.fetchTimeout
	if err == nil && late {
		err = errLate
	}
	if err != nil {
		cloudLogger().Warnw("cloud credential token fetch failed",
			"provider", p.name, "elapsed", time.Since(started).Round(time.Millisecond).String(), "error", err)
	}

	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen != gen || late {
		return nil, ErrUnavailable
	}
	if err != nil {
		p.tok = nil
		p.failUntil = now.Add(p.negativeTTL)
		return nil, ErrUnavailable
	}
	p.tok = tok
	p.renewAt = renewTime(now, tok.Expiry)
	p.failUntil = time.Time{}
	return tok.AccessToken, nil
}

// storedAnswer reports what the cache holds for generation gen: a token that
// is still valid, or ErrUnavailable while a failure is remembered. found is
// false when a fetch is needed.
func (p *provider) storedAnswer(gen uint64) (tok string, found bool, err error) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen != gen {
		return "", false, nil
	}
	if p.tok != nil && now.Before(p.renewAt) {
		return p.tok.AccessToken, true, nil
	}
	if now.Before(p.failUntil) {
		return "", true, ErrUnavailable
	}
	return "", false, nil
}

// renewTime is when a token fetched at now should be replaced: renewMargin
// before it expires, or halfway through a lifetime shorter than twice that.
// A token without an expiry is asked for again each time; its source caches.
func renewTime(now, expiry time.Time) time.Time {
	if expiry.IsZero() {
		return now
	}
	margin := renewMargin
	if half := expiry.Sub(now) / 2; half < margin {
		margin = half
	}
	return expiry.Add(-margin)
}

func (p *provider) fetch(ctx context.Context) (*oauth2.Token, error) {
	p.mu.Lock()
	f := p.override
	if f == nil {
		f = p.source
	}
	p.mu.Unlock()
	if f == nil {
		resolved, err := p.resolve(ctx)
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		p.source = resolved
		p.mu.Unlock()
		f = resolved
	}
	return f(ctx)
}

// resolve finds the process's Application Default Credentials. It does not
// use google.FindDefaultCredentials: that consults metadata.OnGCE, which
// remembers its first answer for the life of the process, so a metadata
// server that was not ready yet would never be seen. A failed resolution is
// not kept; the next fetch after the negative cache resolves again.
func (p *provider) resolve(ctx context.Context) (fetchFunc, error) {
	if path := os.Getenv(adcFileEnv); path != "" {
		return p.fileSource(path)
	}
	if home, err := os.UserHomeDir(); err == nil {
		path := gcloudCredentialsPath(home)
		if _, err := os.Stat(path); err == nil {
			return p.fileSource(path)
		}
	}
	if os.Getenv(metadataHostEnv) == "" && !p.probeMetadata(ctx) {
		return nil, errNoADC
	}
	return p.metadataSource(), nil
}

// gcloudCredentialsPath is where `gcloud auth application-default login`
// writes its credentials.
func gcloudCredentialsPath(home string) string {
	const f = "application_default_credentials.json"
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), "gcloud", f)
	}
	return filepath.Join(home, ".config", "gcloud", f)
}

// fileSource loads a credentials file the operator put in the environment:
// a workload identity federation (external_account) file, gcloud user
// credentials, or a service account key. Nexspence stores none of them.
func (p *provider) fileSource(path string) (fetchFunc, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", adcFileEnv, err)
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return nil, fmt.Errorf("parse credentials file: %w", err)
	}
	// The STS and oauth2 endpoints are reached with stsClient: outside
	// netguard, through the server-wide forward proxy, never a repository's.
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, stsClient())
	creds, err := google.CredentialsFromJSONWithTypeAndParams(ctx, b, google.CredentialsType(head.Type),
		google.CredentialsParams{Scopes: []string{p.scope}})
	if err != nil {
		return nil, fmt.Errorf("load credentials file: %w", err)
	}
	return tokenSourceFetch(creds.TokenSource), nil
}

// tokenSourceFetch adapts an oauth2.TokenSource, which takes no context: its
// requests are bounded by stsClient's timeout and the caller's wait by
// fetchTimeout.
func tokenSourceFetch(ts oauth2.TokenSource) fetchFunc {
	return func(context.Context) (*oauth2.Token, error) {
		return ts.Token()
	}
}

// metadataSource asks the metadata server (GCE_METADATA_HOST, or
// 169.254.169.254) for the default service account's token with p.scope.
func (p *provider) metadataSource() fetchFunc {
	client := metadata.NewClient(metadataClient())
	suffix := "instance/service-accounts/default/token?" + url.Values{"scopes": {p.scope}}.Encode()
	return func(ctx context.Context) (*oauth2.Token, error) {
		body, err := client.GetWithContext(ctx, suffix)
		if err != nil {
			return nil, err
		}
		var res struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int64  `json:"expires_in"`
			TokenType   string `json:"token_type"`
		}
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			return nil, fmt.Errorf("decode metadata token: %w", err)
		}
		if res.AccessToken == "" || res.ExpiresIn <= 0 {
			return nil, errMetadataJSON
		}
		return &oauth2.Token{
			AccessToken: res.AccessToken,
			TokenType:   res.TokenType,
			Expiry:      p.now().Add(time.Duration(res.ExpiresIn) * time.Second),
		}, nil
	}
}

// probeMetadata reports whether a Google metadata server answers at
// p.probeURL within probeTimeout. Another cloud's metadata service at the same
// address answers without the Metadata-Flavor: Google header.
func (p *provider) probeMetadata(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, p.probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.probeURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := metadataClient().Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.Header.Get("Metadata-Flavor") == "Google"
}

// SetTokenSourceForTest makes Token use ts instead of the process's ADC and
// clears the cached token. restore puts the previous source back. For tests
// in other packages; use cloudauthtest.FakeTokens.
func SetTokenSourceForTest(ts oauth2.TokenSource) (restore func()) {
	gcp.mu.Lock()
	prev := gcp.override
	gcp.override = nil
	if ts != nil {
		gcp.override = tokenSourceFetch(ts)
	}
	gcp.resetLocked()
	gcp.mu.Unlock()
	return func() {
		gcp.mu.Lock()
		gcp.override = prev
		gcp.resetLocked()
		gcp.mu.Unlock()
	}
}

// ResetForTest forgets the resolved ADC source, any test source and every
// cached answer, as if the process had just started.
func ResetForTest() {
	gcp.mu.Lock()
	gcp.override = nil
	gcp.source = nil
	gcp.resetLocked()
	gcp.mu.Unlock()
}

func (p *provider) resetLocked() {
	p.gen++
	p.tok = nil
	p.renewAt = time.Time{}
	p.failUntil = time.Time{}
}
