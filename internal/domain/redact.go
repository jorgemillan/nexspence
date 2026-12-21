package domain

import (
	"net/url"
	"strings"
)

const (
	// ProxyPasswordKey is the proxyConfig entry holding the upstream proxy password.
	ProxyPasswordKey = "proxy_password"
	// ProxyPasswordSetKey is a read-only proxyConfig marker the API adds in place of
	// ProxyPasswordKey so clients can tell a password is stored without receiving it.
	ProxyPasswordSetKey = "proxy_password_set"
	// RemotePasswordKey is the proxyConfig entry holding the password sent to the
	// upstream registry itself (HTTP Basic), as opposed to ProxyPasswordKey, which
	// authenticates to an outbound forward proxy on the way there (#281).
	RemotePasswordKey = "remote_password"
	// RemotePasswordSetKey mirrors ProxyPasswordSetKey for RemotePasswordKey.
	RemotePasswordSetKey = "remote_password_set"
	// SecretKeyKey is the blob store config entry holding the S3 secret access key.
	SecretKeyKey = "secret_key"
	// SecretKeySetKey is the read-only blob store config marker the API adds in place
	// of SecretKeyKey, mirroring ProxyPasswordSetKey.
	SecretKeySetKey = "secret_key_set"
)

// SigningKeyKey and SigningKeyPassphraseKey are the formatConfig entries
// holding an apt repository's private signing key and its passphrase.
const (
	SigningKeyKey           = "signing_key"
	SigningKeyPassphraseKey = "signing_key_passphrase"
)

// formatConfigSecretKeys are every formatConfig entry that carries a secret.
// Like proxy passwords they are replaced by a "<key>_set" marker in every
// response, and an update that omits one keeps the stored value
// (GHSA-pg67-wh39-mx9j).
var formatConfigSecretKeys = []string{SigningKeyKey, SigningKeyPassphraseKey}

// FormatConfigSecretKeys returns the formatConfig keys treated as secrets.
func FormatConfigSecretKeys() []string {
	out := make([]string, len(formatConfigSecretKeys))
	copy(out, formatConfigSecretKeys)
	return out
}

// blobStoreSecretKeys are every blob store config entry that carries a
// credential. All of them are stripped from API responses and replaced by a
// "<key>_set" marker; an update that omits one keeps the stored value (see
// handlers.mergeBlobStoreConfig). Azure adds three beyond the S3 secret_key:
// an account key, a connection string (which embeds one), and a SAS token
// that is itself a bearer credential. Google Cloud Storage adds the service
// account key JSON, which holds a private key.
var blobStoreSecretKeys = []string{SecretKeyKey, "account_key", "connection_string", "sas_token", "credentials_json"}

// BlobStoreSecretKeys returns the blob store config keys treated as secrets.
func BlobStoreSecretKeys() []string {
	out := make([]string, len(blobStoreSecretKeys))
	copy(out, blobStoreSecretKeys)
	return out
}

// redactedConfig copies cfg without secretKey, substituting a `<secretKey>_set: true`
// marker when a non-empty secret is present. A nil cfg is returned unchanged.
func redactedConfig(cfg map[string]any, secretKey, setKey string) map[string]any {
	if cfg == nil {
		return nil
	}
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if k == secretKey || k == setKey {
			continue
		}
		out[k] = v
	}
	if s, ok := cfg[secretKey].(string); ok && s != "" {
		out[setKey] = true
	}
	return out
}

// RedactedBlobStore returns a copy of bs with every credential stripped from
// its config, so blob store payloads can be served to any reader. When a
// secret is stored, "<key>_set" is set to true in its place (secret_key
// mirrors the established SecretKeySetKey marker). The input is untouched.
// A gcs config is rebuilt from its closed list of keys instead (see
// redactedGCSConfig).
func RedactedBlobStore(bs BlobStore) BlobStore {
	if bs.Type == "gcs" {
		bs.Config = redactedGCSConfig(bs.Config)
		return bs
	}
	for _, k := range blobStoreSecretKeys {
		setKey := k + "_set"
		if k == SecretKeyKey {
			setKey = SecretKeySetKey
		}
		bs.Config = redactedConfig(bs.Config, k, setKey)
	}
	return bs
}

// redactedGCSConfig keeps only what a reader may see of a gcs config: bucket
// and endpoint when they are strings, anonymous when it is a bool, and
// credentials_json_set when a non-empty credentials_json string is stored.
// Everything else is dropped, so a key outside the closed list that reached
// the row without the handler's validation (a restored backup, SQL), such as
// a loose private_key, is never served. The endpoint is served as
// redactedGCSEndpoint leaves it. A nil cfg stays nil.
func redactedGCSConfig(cfg map[string]any) map[string]any {
	if cfg == nil {
		return nil
	}
	out := make(map[string]any, 4)
	if s, ok := cfg["bucket"].(string); ok {
		out["bucket"] = s
	}
	if s, ok := cfg["endpoint"].(string); ok {
		if ep, ok := redactedGCSEndpoint(s); ok {
			out["endpoint"] = ep
		}
	}
	if b, ok := cfg["anonymous"].(bool); ok {
		out["anonymous"] = b
	}
	if s, ok := cfg["credentials_json"].(string); ok && s != "" {
		out["credentials_json_set"] = true
	}
	return out
}

// redactedGCSEndpoint returns what a reader may see of a gcs endpoint, and
// false when it must not be served at all. Empty (the public endpoint) and the
// shape the gcs validator accepts — an absolute http or https URL, in any
// case, with a host, an optional port and no path beyond "/" — are returned
// as stored, minus any userinfo. Anything else, including a query or a
// fragment, can only come from a restored backup or SQL and may hide a
// secret that is not userinfo ("user:secret@host" without a scheme,
// "?key=secret"), so it is not served.
func redactedGCSEndpoint(s string) (string, bool) {
	if s == "" {
		return s, true
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" ||
		(u.Scheme != "http" && u.Scheme != "https") ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return "", false
	}
	if u.User != nil {
		u.User = nil
		return u.String(), true
	}
	return s, true
}

// RedactedBlobStores applies RedactedBlobStore to every entry, leaving the input slice intact.
func RedactedBlobStores(list []BlobStore) []BlobStore {
	if list == nil {
		return nil
	}
	out := make([]BlobStore, len(list))
	for i, bs := range list {
		out[i] = RedactedBlobStore(bs)
	}
	return out
}

// RedactedRepository returns a copy of r with proxy credentials stripped from
// proxyConfig and signing secrets from formatConfig, so repository payloads
// can be served to any reader. When a password
// is stored, ProxyPasswordSetKey is set to true in its place. The input is untouched.
func RedactedRepository(r Repository) Repository {
	r.ProxyConfig = redactedConfig(r.ProxyConfig, ProxyPasswordKey, ProxyPasswordSetKey)
	r.ProxyConfig = redactedConfig(r.ProxyConfig, RemotePasswordKey, RemotePasswordSetKey)
	for _, k := range formatConfigSecretKeys {
		r.FormatConfig = redactedConfig(r.FormatConfig, k, k+"_set")
	}
	return r
}

// RedactedRepositories applies RedactedRepository to every entry, leaving the input slice intact.
func RedactedRepositories(list []Repository) []Repository {
	if list == nil {
		return nil
	}
	out := make([]Repository, len(list))
	for i, r := range list {
		out[i] = RedactedRepository(r)
	}
	return out
}

const (
	// RemoteAuthKey is the proxyConfig entry that picks how a proxy
	// authenticates to its upstream. Absent or "" keeps HTTP Basic from
	// remote_username/remote_password. It names a mode, never a secret, so
	// responses show it as stored.
	RemoteAuthKey = "remote_auth"
	// RemoteAuthGCP sends a Google access token from the process's Application
	// Default Credentials as Basic "oauth2accesstoken:<token>".
	RemoteAuthGCP = "gcp"
)

// RemoteAuthMode reads proxyConfig.remote_auth exactly as stored: no trimming,
// no case folding, no conversion. Absent or "" is ("", true), the Basic
// behavior of today. "gcp" is the only other value accepted. Anything else —
// another string, null, a number, a bool, an object — is ("", false): the
// caller refuses to save it and, if one arrives some other way (restore,
// import, SQL), sends nothing upstream.
func RemoteAuthMode(pc map[string]any) (mode string, ok bool) {
	raw, present := pc[RemoteAuthKey]
	if !present {
		return "", true
	}
	s, isString := raw.(string)
	if !isString {
		return "", false
	}
	switch s {
	case "":
		return "", true
	case RemoteAuthGCP:
		return RemoteAuthGCP, true
	}
	return "", false
}
