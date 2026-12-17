package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/domain"
)

// A gcs blob store config holds exactly these keys. The list is closed on
// purpose: blob store configs are served to every authenticated reader, and
// only the credential is redacted, so anything else an operator (or a tool
// that flattens a service account key) puts there would be served as is.
const (
	gcsKeyBucket          = "bucket"
	gcsKeyEndpoint        = "endpoint"
	gcsKeyCredentialsJSON = "credentials_json"
	gcsKeyAnonymous       = "anonymous"
)

// gcsMaxCredentialsJSON caps the service account key. A real one is ~2.4 KB.
const gcsMaxCredentialsJSON = 64 * 1024

// gcsPublicEndpoint is the endpoint an empty "endpoint" stands for.
const gcsPublicEndpoint = "https://storage.googleapis.com"

// gcsStorageScope is the only scope a credentials_json token is asked
// for: enough to put, get, list, delete and compose objects, and useless
// against any other Google API.
const gcsStorageScope = "https://www.googleapis.com/auth/devstorage.read_write"

// gcsTokenURIs are the token endpoints a service account key may name, by
// host and path; anything else would make the server sign an assertion for a
// URL chosen in the config.
var gcsTokenURIs = map[string]string{
	"oauth2.googleapis.com": "/token",
	"accounts.google.com":   "/o/oauth2/token",
	"www.googleapis.com":    "/oauth2/v4/token",
}

// gcsKnownCredentialKeys are the service account fields the credential is
// read from. x/oauth2 matches JSON keys case-insensitively, so each must be
// spelled exactly like this, and only once.
var gcsKnownCredentialKeys = []string{"type", "token_uri", "universe_domain", "client_email", "private_key", "private_key_id"}

// GCS credential modes, as GCSMode reports them.
const (
	GCSModeADC       = "adc"
	GCSModeJSON      = "json"
	GCSModeAnonymous = "anonymous"
)

// GCSConfigError reports why a gcs blob store config is refused. It is meant
// for the administrator editing the store: Key names the config key (or the
// server setting) at fault and Reason the rule, never the value.
type GCSConfigError struct {
	Key    string
	Reason string
}

func (e *GCSConfigError) Error() string { return e.Key + ": " + e.Reason }

func gcsConfigErr(key, reason string) error { return &GCSConfigError{Key: key, Reason: reason} }

// GCSValidateOptions selects which rules ValidateGCSConfig applies. The zero
// value applies every rule: creating a store, testing a connection, starting
// the server with storage.default_type=gcs.
type GCSValidateOptions struct {
	// Shape checks only the key list and the value types. An edit runs it on
	// the body it received, before merging it with the stored config: the
	// merge would silently drop a credential that is not a string.
	Shape bool
	// SkipPolicy leaves out the ADC rules that depend on the operator's
	// outbound.cloud_auth.gcp policy (provider enabled, endpoint listed). An
	// edit that changes none of bucket, endpoint, credentials_json and
	// anonymous does not re-check them: the transport gate still refuses to
	// send a token where the policy no longer allows it.
	SkipPolicy bool
	// Persisted is for a config read back from the database (the store
	// constructor): rows restored from a backup or written by the startup
	// sync never went through the handler, so every security rule still
	// applies, but keys outside the list are tolerated.
	Persisted bool
}

// ValidateGCSConfig checks a gcs blob store config against the rules of
// spec 50 (R2) without touching the network: no URL the config names is
// contacted. pol is the operator's GCP provider policy, which governs the
// store's ADC mode. Errors are *GCSConfigError.
func ValidateGCSConfig(cfg map[string]any, pol cloudauth.Policy, opts GCSValidateOptions) error {
	if err := validateGCSShape(cfg, opts.Persisted); err != nil {
		return err
	}
	if opts.Shape {
		return nil
	}
	if err := validateGCSBucket(cfg[gcsKeyBucket]); err != nil {
		return err
	}
	creds, _ := cfg[gcsKeyCredentialsJSON].(string)
	anonymous, _ := cfg[gcsKeyAnonymous].(bool)
	endpoint, _ := cfg[gcsKeyEndpoint].(string)
	if anonymous {
		if endpoint == "" {
			return gcsConfigErr(gcsKeyAnonymous, "requires endpoint: anonymous access is only for emulators")
		}
		if creds != "" {
			return gcsConfigErr(gcsKeyAnonymous, "cannot be combined with credentials_json")
		}
	}
	u, err := parseGCSEndpoint(endpoint, anonymous)
	if err != nil {
		return err
	}
	switch GCSMode(cfg) {
	case GCSModeAnonymous:
		return nil
	case GCSModeJSON:
		if _, err := gcsCredentialTokenURL(creds); err != nil {
			return err
		}
		return checkGCSGoogleEndpoint(u)
	default:
		if opts.SkipPolicy {
			return nil
		}
		return checkGCSADCEndpoint(u, pol)
	}
}

// validateGCSShape enforces the closed key list and the value types. The
// read-only "<secret>_set" markers a client echoes back are dropped by the
// handler and ignored here.
func validateGCSShape(cfg map[string]any, persisted bool) error {
	markers := make(map[string]bool)
	for _, k := range domain.BlobStoreSecretKeys() {
		markers[k+"_set"] = true
	}
	markers[domain.SecretKeySetKey] = true
	for k, v := range cfg {
		switch k {
		case gcsKeyBucket, gcsKeyEndpoint:
			if _, ok := v.(string); !ok {
				return gcsConfigErr(k, "must be a string")
			}
		case gcsKeyCredentialsJSON:
			s, ok := v.(string)
			if !ok {
				return gcsConfigErr(k, "must be a string holding a service account key in JSON")
			}
			if len(s) > gcsMaxCredentialsJSON {
				return gcsConfigErr(k, "is larger than 64 KiB")
			}
		case gcsKeyAnonymous:
			if _, ok := v.(bool); !ok {
				return gcsConfigErr(k, "must be a boolean")
			}
		default:
			if markers[k] {
				if _, ok := v.(bool); ok {
					continue
				}
			}
			if persisted {
				continue
			}
			return gcsConfigErr(gcsKeyName(k), "is not a gcs blob store setting (allowed: bucket, endpoint, credentials_json, anonymous)")
		}
	}
	return nil
}

// gcsKeyName returns k for an error message when it is a plain identifier;
// anything else could carry data, and is not repeated.
func gcsKeyName(k string) string {
	if k == "" || len(k) > 64 {
		return "config"
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return "config"
		}
	}
	return k
}

// validateGCSBucket applies Google's bucket naming rules: 3-63 characters of
// [a-z0-9_-], or up to 222 with dots, each dot-separated component 1-63
// characters, starting and ending with a letter or digit.
func validateGCSBucket(v any) error {
	name, _ := v.(string)
	const reason = "must be a GCS bucket name: 3-63 characters of a-z, 0-9, '-' and '_' " +
		"(up to 222 with dots, each part at most 63), starting and ending with a letter or digit"
	if name == "" {
		return gcsConfigErr(gcsKeyBucket, "is required")
	}
	maxLen := 63
	if strings.Contains(name, ".") {
		maxLen = 222
	}
	if len(name) < 3 || len(name) > maxLen {
		return gcsConfigErr(gcsKeyBucket, reason)
	}
	alnum := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	if !alnum(name[0]) || !alnum(name[len(name)-1]) {
		return gcsConfigErr(gcsKeyBucket, reason)
	}
	for _, part := range strings.Split(name, ".") {
		if part == "" || len(part) > 63 {
			return gcsConfigErr(gcsKeyBucket, reason)
		}
		for i := 0; i < len(part); i++ {
			if c := part[i]; !alnum(c) && c != '-' && c != '_' {
				return gcsConfigErr(gcsKeyBucket, reason)
			}
		}
	}
	return nil
}

// parseGCSEndpoint checks that endpoint is only a scheme, a host and an
// optional port — no path beyond "/", query, fragment or userinfo — and
// returns it parsed. Empty stands for the public endpoint. Only an anonymous
// store (an emulator) may use plain http.
func parseGCSEndpoint(endpoint string, anonymous bool) (*url.URL, error) {
	if endpoint == "" {
		endpoint = gcsPublicEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Opaque != "" {
		return nil, gcsConfigErr(gcsKeyEndpoint, "is not a valid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !anonymous) {
		if anonymous {
			return nil, gcsConfigErr(gcsKeyEndpoint, "scheme must be http or https")
		}
		return nil, gcsConfigErr(gcsKeyEndpoint, "scheme must be https")
	}
	if u.User != nil {
		return nil, gcsConfigErr(gcsKeyEndpoint, "userinfo is not allowed")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, gcsConfigErr(gcsKeyEndpoint, "host is missing")
	}
	if (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, gcsConfigErr(gcsKeyEndpoint, "must be a scheme and host only, without a path")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, gcsConfigErr(gcsKeyEndpoint, "must not have a query")
	}
	if u.Fragment != "" || strings.Contains(endpoint, "#") {
		return nil, gcsConfigErr(gcsKeyEndpoint, "must not have a fragment")
	}
	return u, nil
}

// checkGCSADCEndpoint applies the operator's GCP provider policy: the process
// identity's token may only go to a listed host, and only when the provider
// is enabled.
func checkGCSADCEndpoint(u *url.URL, pol cloudauth.Policy) error {
	if !pol.Enabled {
		return gcsConfigErr("outbound.cloud_auth.gcp.enabled",
			"must be true for a store that uses the server's Application Default Credentials (set credentials_json, or anonymous for an emulator)")
	}
	if err := pol.CheckRemoteURL(u.String()); err != nil {
		return gcsConfigErr(gcsKeyEndpoint, err.Error())
	}
	return nil
}

// isGoogleAPIHost reports whether host (lowercase) is storage.googleapis.com
// or another *.googleapis.com host.
func isGoogleAPIHost(host string) bool {
	return strings.HasSuffix(host, ".googleapis.com")
}

// checkGCSGoogleEndpoint holds a credentials_json store to Google's hosts:
// the key's token is a bearer credential for the service account, so it
// goes nowhere else, whatever the ADC provider's list says. The URL grammar
// is the GCP provider's (https, port 443, DNS name).
func checkGCSGoogleEndpoint(u *url.URL) error {
	host := strings.ToLower(u.Hostname())
	if err := (cloudauth.Policy{AllowedHosts: []string{host}}).CheckRemoteURL(u.String()); err != nil {
		return gcsConfigErr(gcsKeyEndpoint, err.Error())
	}
	if !isGoogleAPIHost(host) {
		return gcsConfigErr(gcsKeyEndpoint,
			"a store with credentials_json only talks to storage.googleapis.com or another *.googleapis.com host")
	}
	return nil
}

// gcsCredentialTokenURL validates a service account key and returns the
// token endpoint its assertions may be sent to. Nothing in the key is
// contacted, and no message repeats any of its content.
func gcsCredentialTokenURL(raw string) (string, error) {
	invalid := func(reason string) (string, error) { return "", gcsConfigErr(gcsKeyCredentialsJSON, reason) }
	if len(raw) > gcsMaxCredentialsJSON {
		return invalid("is larger than 64 KiB")
	}
	if strings.HasPrefix(raw, "\xef\xbb\xbf") {
		return invalid("must not start with a byte order mark")
	}
	top, err := scanGCSCredential([]byte(raw))
	if err != nil {
		return invalid(err.Error())
	}
	if reason := gcsCheckCredentialKeys(top); reason != "" {
		return invalid(reason)
	}
	typ, ok := top["type"]
	if !ok {
		return invalid(`has no "type"; it must be a service account key`)
	}
	if typ.str != "service_account" {
		return invalid(`must be a service account key ("type": "service_account")`)
	}
	if ud := top["universe_domain"]; ud.str != "" && ud.str != "googleapis.com" {
		return invalid(`universe_domain must be googleapis.com`)
	}
	return gcsCheckTokenURI(top["token_uri"].str)
}

// gcsCheckTokenURI returns the token endpoint a key's token_uri stands for:
// Google's when absent, else one of gcsTokenURIs on https and port 443, with
// nothing else in the URL.
func gcsCheckTokenURI(tokenURI string) (string, error) {
	if tokenURI == "" {
		return "https://oauth2.googleapis.com/token", nil
	}
	refuse := func() (string, error) {
		return "", gcsConfigErr(gcsKeyCredentialsJSON, "token_uri must be a Google token endpoint")
	}
	u, err := url.Parse(tokenURI)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(tokenURI, "#") {
		return refuse()
	}
	if port := u.Port(); (port != "" && port != "443") || strings.HasSuffix(u.Host, ":") {
		return refuse()
	}
	host := strings.ToLower(u.Hostname())
	path, ok := gcsTokenURIs[host]
	if !ok || u.Path != path || u.RawPath != "" {
		return refuse()
	}
	return "https://" + host + path, nil
}

// gcsCheckCredentialKeys reports what is wrong with a key's top-level member
// names and types, or "" when nothing is.
func gcsCheckCredentialKeys(top map[string]gcsCredentialValue) string {
	for k := range top {
		for _, known := range gcsKnownCredentialKeys {
			if k != known && strings.EqualFold(k, known) {
				return "has a service account field spelled with different capitalization"
			}
		}
		if strings.EqualFold(k, "web") || strings.EqualFold(k, "installed") {
			return "must be a service account key, not an OAuth client"
		}
	}
	for _, k := range gcsKnownCredentialKeys {
		if v, ok := top[k]; ok && !v.isString {
			return "has a service account field that is not a string"
		}
	}
	return ""
}

// gcsCredentialValue is a top-level member of a service account key.
type gcsCredentialValue struct {
	isString bool
	str      string
}

var (
	errGCSCredentialJSON      = errors.New("is not valid JSON")
	errGCSCredentialObject    = errors.New("must be a JSON object")
	errGCSCredentialDuplicate = errors.New("has a key more than once (keys are compared without regard to case)")
)

// scanGCSCredential walks raw token by token. encoding/json keeps the last
// of two duplicate keys and x/oauth2 matches keys case-insensitively, so a
// validator that unmarshalled into a map could check one token_uri while
// the library used another. Every object, at any depth, is held to unique
// keys under case-insensitive comparison.
func scanGCSCredential(raw []byte) (map[string]gcsCredentialValue, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, errGCSCredentialJSON
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		if _, err := skipGCSValue(dec, tok); err != nil {
			return nil, err
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, errGCSCredentialJSON
		}
		return nil, errGCSCredentialObject
	}
	top, err := scanGCSObject(dec, true)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errGCSCredentialJSON
	}
	return top, nil
}

// scanGCSObject reads the members of an object whose '{' was consumed. When
// collect is set it returns the values of the members.
func scanGCSObject(dec *json.Decoder, collect bool) (map[string]gcsCredentialValue, error) {
	out := make(map[string]gcsCredentialValue)
	seen := make(map[string]bool)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errGCSCredentialJSON
		}
		if d, ok := tok.(json.Delim); ok && d == '}' {
			return out, nil
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errGCSCredentialJSON
		}
		folded := strings.ToLower(key)
		if seen[folded] {
			return nil, errGCSCredentialDuplicate
		}
		seen[folded] = true
		vtok, err := dec.Token()
		if err != nil {
			return nil, errGCSCredentialJSON
		}
		v, err := skipGCSValue(dec, vtok)
		if err != nil {
			return nil, err
		}
		if collect {
			out[key] = v
		}
	}
}

// skipGCSValue consumes the value that starts with tok, checking nested
// objects for duplicate keys.
func skipGCSValue(dec *json.Decoder, tok json.Token) (gcsCredentialValue, error) {
	switch t := tok.(type) {
	case string:
		return gcsCredentialValue{isString: true, str: t}, nil
	case json.Delim:
		switch t {
		case '{':
			_, err := scanGCSObject(dec, false)
			return gcsCredentialValue{}, err
		case '[':
			for {
				next, err := dec.Token()
				if err != nil {
					return gcsCredentialValue{}, errGCSCredentialJSON
				}
				if d, ok := next.(json.Delim); ok && d == ']' {
					return gcsCredentialValue{}, nil
				}
				if _, err := skipGCSValue(dec, next); err != nil {
					return gcsCredentialValue{}, err
				}
			}
		default:
			return gcsCredentialValue{}, errGCSCredentialJSON
		}
	default:
		return gcsCredentialValue{}, nil
	}
}

// GCSMode reports how a gcs store authenticates: "anonymous" (no token, an
// emulator), "json" (its own service account key) or "adc" (the server's
// Application Default Credentials through internal/cloudauth).
func GCSMode(cfg map[string]any) string {
	if anonymous, _ := cfg[gcsKeyAnonymous].(bool); anonymous {
		return GCSModeAnonymous
	}
	if creds, _ := cfg[gcsKeyCredentialsJSON].(string); creds != "" {
		return GCSModeJSON
	}
	return GCSModeADC
}

// GCSEndpointHost returns the host (and non-default port) of a gcs store's
// endpoint for the audit log: lowercase, without userinfo, path or query,
// "storage.googleapis.com" for an empty endpoint and "invalid" for anything
// that is not a plain host name.
func GCSEndpointHost(cfg map[string]any) string {
	v, ok := cfg[gcsKeyEndpoint]
	if !ok || v == nil {
		v = ""
	}
	raw, ok := v.(string)
	if !ok {
		return "invalid"
	}
	if raw == "" {
		raw = gcsPublicEndpoint
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "invalid"
	}
	host := strings.ToLower(u.Host)
	if strings.EqualFold(u.Scheme, "https") {
		host = strings.TrimSuffix(host, ":443")
	}
	if len(host) > 253+6 {
		return "invalid"
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' {
			return "invalid"
		}
	}
	return host
}

// gcsGoogleIdentity names Google's global bucket namespace in a physical
// store identity: every *.googleapis.com endpoint, and the empty one, reach
// the same buckets.
const gcsGoogleIdentity = "googleapis.com"

func gcsIdentity(endpointID, bucket string) string {
	return "gcs|" + endpointID + "|" + bucket
}

// gcsEndpointIdentity reduces a gcs endpoint to the namespace it serves:
// gcsGoogleIdentity for Google's hosts and the empty endpoint, else
// "<scheme>://<host>[:port]" lowercase with the scheme's default port
// dropped (an emulator). Path, query and credentials play no part. "" when
// the endpoint does not parse.
func gcsEndpointIdentity(endpoint string) string {
	if endpoint == "" {
		return gcsGoogleIdentity
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "googleapis.com" || isGoogleAPIHost(host) {
		return gcsGoogleIdentity
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostport := u.Hostname()
	if strings.Contains(hostport, ":") {
		hostport = "[" + hostport + "]"
	}
	hostport = strings.ToLower(hostport)
	if port != "" {
		hostport += ":" + port
	}
	return scheme + "://" + hostport
}

// isGCSInteropEndpoint reports whether an s3 store's endpoint is the GCS
// interoperability API itself: https on the default port, host
// storage.googleapis.com, nothing after it but "/".
func isGCSInteropEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	if strings.HasSuffix(u.Host, ":") || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	return strings.EqualFold(u.Hostname(), "storage.googleapis.com")
}
