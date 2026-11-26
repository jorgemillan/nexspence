package cloudauth

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Reasons a URL or a list entry is refused. They name the rule, never the
// value: a remote_url can carry userinfo.
var (
	errInvalidURL   = errors.New("not a valid URL")
	errScheme       = errors.New("scheme must be https")
	errMissingHost  = errors.New("host is missing")
	errUserinfo     = errors.New("userinfo is not allowed")
	errPort         = errors.New("port must be 443")
	errNotDNS       = errors.New("host must be a DNS name, not an IP address")
	errInvalidChars = errors.New("host has invalid characters")
	errNotAllowed   = errors.New("host is not in outbound.cloud_auth.gcp.allowed_hosts")

	errEmptyEntry    = errors.New("empty entry")
	errEntryURL      = errors.New("must be a host name, not a URL")
	errEntryPort     = errors.New("must be a host name without a port")
	errEntryWildcard = errors.New(`a wildcard must be "*.<suffix>" with at least two labels in the suffix`)
)

// googleSuffixes are the domains a "*." entry may cover without a warning.
var googleSuffixes = []string{"pkg.dev", "googleapis.com"}

// CheckRemoteURL reports why raw may not be the remote_url of a proxy that
// sends this provider's token, or nil when it may. The URL must be https on
// the default port, with no userinfo, and its host must be a DNS name listed
// in AllowedHosts. The error is the reason alone; it never repeats the URL.
func (p Policy) CheckRemoteURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errInvalidURL
	}
	return p.checkURL(u)
}

// AllowsRequest reports whether an outbound request to u may carry this
// provider's token. It applies the CheckRemoteURL rules to every request, so
// a host the upstream named (a Cargo "dl", a redirect) is held to the list too.
func (p Policy) AllowsRequest(u *url.URL) bool {
	return u != nil && p.checkURL(u) == nil
}

func (p Policy) checkURL(u *url.URL) error {
	if !strings.EqualFold(u.Scheme, "https") {
		return errScheme
	}
	if u.Opaque != "" || u.Host == "" {
		return errMissingHost
	}
	if u.User != nil {
		return errUserinfo
	}
	// SplitHostPort also catches an empty port ("host:"), which u.Port()
	// reports as no port at all.
	if _, port, err := net.SplitHostPort(u.Host); err == nil && port != "443" {
		return errPort
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errMissingHost
	}
	if net.ParseIP(host) != nil {
		return errNotDNS
	}
	if err := checkHostName(host); err != nil {
		return err
	}
	if !hostListed(host, p.AllowedHosts) {
		return errNotAllowed
	}
	return nil
}

// checkHostName accepts a lowercase DNS name: [a-z0-9.-] only, no empty label
// (so no leading or trailing dot), and a last label that does not start with
// a digit, which rules out IPv4 literals and their numeric spellings
// (2130706433, 0x7f.1) whatever a resolver would make of them.
func checkHostName(h string) error {
	if h == "" {
		return errInvalidChars
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return errInvalidChars
		}
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" {
			return errInvalidChars
		}
	}
	if last := labels[len(labels)-1]; last[0] >= '0' && last[0] <= '9' {
		return errNotDNS
	}
	return nil
}

// hostListed matches a validated, lowercase host against the list. "*.s"
// needs at least one label before ".s": "pkg.dev" does not match "*.pkg.dev".
func hostListed(host string, entries []string) bool {
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if suffix, ok := strings.CutPrefix(e, "*."); ok {
			if suffix != "" && strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if host == e {
			return true
		}
	}
	return false
}

// validateEntry checks one allowed_hosts entry and returns it normalized.
func validateEntry(raw string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case e == "":
		return "", errEmptyEntry
	case strings.Contains(e, "://"):
		return "", errEntryURL
	case net.ParseIP(strings.Trim(e, "[]")) != nil:
		return "", errNotDNS
	case strings.Contains(e, ":"):
		return "", errEntryPort
	case e == "*":
		return "", errEntryWildcard
	}
	if suffix, ok := strings.CutPrefix(e, "*."); ok {
		if !strings.Contains(suffix, ".") {
			return "", errEntryWildcard
		}
		if err := checkHostName(suffix); err != nil {
			return "", err
		}
		return e, nil
	}
	if err := checkHostName(e); err != nil {
		return "", err
	}
	return e, nil
}

// wideWildcardWarning names a "*." entry whose suffix is not a Google domain
// the token is meant for. An exact host never warns.
func wideWildcardWarning(entry string) string {
	suffix, ok := strings.CutPrefix(entry, "*.")
	if !ok {
		return ""
	}
	for _, g := range googleSuffixes {
		if suffix == g || strings.HasSuffix(suffix, "."+g) {
			return ""
		}
	}
	return fmt.Sprintf("outbound.cloud_auth.gcp.allowed_hosts entry %q is a wide wildcard: "+
		"the server's Google access token may be sent to any host under %q", entry, suffix)
}
