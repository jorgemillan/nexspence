package storage

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
)

// A gcs store talks to Google through its own http.Client, handed to the
// SDK with option.WithHTTPClient (which takes precedence over every other
// client option, so the SDK never adds credentials of its own). Every request
// goes through the same chain:
//
//	gate → authRT → base
//
// gate decides, on every request and before any token is asked for, whether
// the URL may be reached at all: the operator's GCP provider policy for ADC,
// Google's hosts for a service account key, anything for an anonymous
// (emulator) store, which carries no token. A redirect, the session URL of a
// resumable upload and any host the SDK's environment picks all pass through
// it. authRT adds the bearer token. base is a per-store clone of the default
// transport (environment proxy, SSL_CERT_FILE), so a store can drop its idle
// connections without touching anyone else's.

// errGCSEndpointNotAllowed is the gate's answer. Its text must not contain
// anything the SDK's retry predicate matches on ("connection refused", ...).
var errGCSEndpointNotAllowed = errors.New("gcs: request blocked by the outbound policy")

// gcsTokenError wraps a failure to obtain a token. Its text is fixed: the
// cause can carry the token endpoint's response body.
type gcsTokenError struct{ cause error }

func (e *gcsTokenError) Error() string { return "gcs: credentials unavailable" }
func (e *gcsTokenError) Unwrap() error { return e.cause }

// gcsTokenTimeout bounds a credentials_json token request, like the 5 s
// cloudauth gives an ADC fetch.
const gcsTokenTimeout = 5 * time.Second

// gcsIdleConnTimeout keeps a store's idle connections short-lived.
const gcsIdleConnTimeout = 30 * time.Second

// gcsTransportHook replaces base under the gate in tests (other packages
// included), so they exercise the real gate and auth layers against a fake.
var gcsTransportHook atomic.Pointer[http.RoundTripper]

// SetGCSTransportForTest makes every gcs store and credentials_json token
// client built from now on send its requests through rt instead of a clone of
// the default transport, below the gate and the auth layer. It returns a
// function restoring the previous one. Tests only.
func SetGCSTransportForTest(rt http.RoundTripper) (restore func()) {
	var prev *http.RoundTripper
	if rt == nil {
		prev = gcsTransportHook.Swap(nil)
	} else {
		prev = gcsTransportHook.Swap(&rt)
	}
	return func() { gcsTransportHook.Store(prev) }
}

// newGCSBase returns the transport under the gate: the test hook, or a clone
// of the default transport (proxy from the environment, like the S3 and
// Azure stores).
func newGCSBase() http.RoundTripper {
	if p := gcsTransportHook.Load(); p != nil {
		return *p
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.IdleConnTimeout = gcsIdleConnTimeout
	return tr
}

// gcsHTTPClient is the client a store hands the SDK, and the base transport
// whose idle connections Close releases.
type gcsHTTPClient struct {
	client *http.Client
	base   http.RoundTripper
}

// newGCSHTTPClient builds the gate → authRT → base chain for a store in mode
// (GCSModeADC, GCSModeJSON or GCSModeAnonymous). creds is the service account
// key of a credentials_json store; it is validated here again, whatever path
// the config took, and nothing it names is contacted when it is refused.
func newGCSHTTPClient(mode, creds string) (*gcsHTTPClient, error) {
	var allow func(*url.URL) bool
	var token func(*http.Request) (string, error)
	switch mode {
	case GCSModeAnonymous:
		allow = func(*url.URL) bool { return true }
	case GCSModeJSON:
		ts, err := newGCSKeyTokenSource(creds)
		if err != nil {
			return nil, err
		}
		allow = func(u *url.URL) bool { return checkGCSGoogleEndpoint(u) == nil }
		token = func(*http.Request) (string, error) {
			tok, err := ts.Token()
			if err != nil {
				return "", err
			}
			return tok.AccessToken, nil
		}
	default:
		allow = func(u *url.URL) bool {
			pol := cloudauth.Current()
			return pol.Enabled && pol.AllowsRequest(u)
		}
		// The cached token, and its renewal before it expires, are
		// cloudauth's; the wait for one honors the request's context.
		token = func(req *http.Request) (string, error) { return cloudauth.Token(req.Context()) }
	}
	base := newGCSBase()
	var next = base
	if token != nil {
		next = &gcsAuthRT{token: token, next: base}
	}
	return &gcsHTTPClient{
		client: &http.Client{
			Transport: &gcsGate{allow: allow, next: next},
			// Never follow a redirect: a 3xx goes back to the SDK as an error.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base: base,
	}, nil
}

// newGCSKeyTokenSource turns a validated service account key into a token
// source: a JWT bearer flow for the storage scope only, posted to the token
// endpoint the validation settled on, never to one the JSON could still
// smuggle in (audience, other capitalizations).
func newGCSKeyTokenSource(creds string) (oauth2.TokenSource, error) {
	tokenURL, err := gcsCredentialTokenURL(creds)
	if err != nil {
		return nil, err
	}
	cfg, err := google.JWTConfigFromJSON([]byte(creds), gcsStorageScope)
	if err != nil {
		// Its text can quote the key; the validation above already said
		// what is wrong with it in a way that does not.
		return nil, gcsConfigErr(gcsKeyCredentialsJSON, "is not a usable service account key")
	}
	cfg.TokenURL = tokenURL
	cfg.Audience = ""
	cfg.Subject = ""
	// The context only picks the HTTP client; it lives as long as the store.
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, gcsTokenClient(tokenURL))
	return cfg.TokenSource(ctx), nil
}

// gcsTokenClient posts a credentials_json store's signed assertion: within
// 5 s, only to the token endpoint's own host and never following a redirect,
// which would re-post the assertion elsewhere.
func gcsTokenClient(tokenURL string) *http.Client {
	host := ""
	if u, err := url.Parse(tokenURL); err == nil {
		host = strings.ToLower(u.Host)
	}
	return &http.Client{
		Timeout: gcsTokenTimeout,
		Transport: &gcsGate{
			allow: func(u *url.URL) bool { return strings.EqualFold(u.Scheme, "https") && strings.ToLower(u.Host) == host },
			next:  newGCSBase(),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// gcsGate refuses a request whose URL may not be reached, before anything
// below it runs — the token included.
type gcsGate struct {
	allow func(*url.URL) bool
	next  http.RoundTripper
}

func (g *gcsGate) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.allow(req.URL) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errGCSEndpointNotAllowed
	}
	return g.next.RoundTrip(req)
}

// CloseIdleConnections forwards to the base transport; the SDK's Client.Close
// reaches it through http.Client.CloseIdleConnections.
func (g *gcsGate) CloseIdleConnections() { closeIdle(g.next) }

// gcsAuthRT adds the bearer token to a request the gate let through.
type gcsAuthRT struct {
	token func(*http.Request) (string, error)
	next  http.RoundTripper
}

func (a *gcsAuthRT) RoundTrip(req *http.Request) (*http.Response, error) {
	tok, err := a.token(req)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, &gcsTokenError{cause: err}
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+tok)
	return a.next.RoundTrip(r)
}

func (a *gcsAuthRT) CloseIdleConnections() { closeIdle(a.next) }

func closeIdle(rt http.RoundTripper) {
	if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
