package cloudauth

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// restorePolicy puts the package policy back after a test that calls Configure.
func restorePolicy(t *testing.T) {
	t.Helper()
	prev := Current()
	t.Cleanup(func() {
		_, err := Configure(prev)
		require.NoError(t, err)
	})
}

func defaultPolicy() Policy {
	return Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}}
}

func TestCheckRemoteURL_DeceptiveHosts(t *testing.T) {
	p := defaultPolicy()
	rejected := []struct {
		host   string
		reason string
	}{
		{"attacker.example", "allowed_hosts"},
		{"evil.pkg.dev.attacker.example", "allowed_hosts"},
		{"pkg.dev.evil.com", "allowed_hosts"},
		{"pkg.dev", "allowed_hosts"},
		{".pkg.dev", "invalid characters"},
		{"x.pkg.dev.", "invalid characters"},
		{"attacker.example#@x.pkg.dev", "allowed_hosts"},
		{"attacker.example?.pkg.dev", "allowed_hosts"},
		{"x.pkg.dev@attacker.example", "userinfo"},
		{"attacker.example@x.pkg.dev", "userinfo"},
		{"user@x.pkg.dev", "userinfo"},
		{"x.pkg。dev", ""},
		{"ｅvil.pkg.dev", ""},
		{"2130706433", "IP address"},
		{"0x7f.1", "IP address"},
		{"10.0.0.1", "IP address"},
		{"[::1]", "IP address"},
		{"169.254.169.254", "IP address"},
		{"europe-west1-docker.pkg.dev:8443", "port must be 443"},
	}
	for _, tt := range rejected {
		t.Run(tt.host, func(t *testing.T) {
			err := p.CheckRemoteURL("https://" + tt.host)
			require.Error(t, err)
			if tt.reason != "" {
				require.Contains(t, err.Error(), tt.reason)
			}
		})
	}
	for _, raw := range []struct{ url, reason string }{
		{"https:/x.pkg.dev", "host is missing"},
		{"http://europe-west1-docker.pkg.dev", "scheme must be https"},
		{"HTTP://europe-west1-docker.pkg.dev", "scheme must be https"},
		{"https:x.pkg.dev", "host is missing"},
		{"europe-west1-docker.pkg.dev/p/r", "scheme must be https"},
		{"https://", "host is missing"},
		{"https://x.pkg.dev:", "port must be 443"},
		{"https://x.pkg.dev:0443", "port must be 443"},
		{"https://x.pkg.dev:443:443", ""},
		{"https://%zz.pkg.dev", ""},
		{"https://x..pkg.dev", "invalid characters"},
		{"https://x_y.pkg.dev", "invalid characters"},
		{"", ""},
	} {
		t.Run("url "+raw.url, func(t *testing.T) {
			err := p.CheckRemoteURL(raw.url)
			require.Error(t, err)
			if raw.reason != "" {
				require.Contains(t, err.Error(), raw.reason)
			}
		})
	}
	for _, ok := range []string{
		"https://europe-west1-docker.pkg.dev/p/r",
		"https://europe-west1-docker.pkg.dev:443/p/r",
		"https://EUROPE-WEST1-DOCKER.pkg.dev/p/r",
		"https://europe-west1-docker.pkg.dev",
	} {
		t.Run("accepted "+ok, func(t *testing.T) {
			require.NoError(t, p.CheckRemoteURL(ok))
		})
	}
}

func TestCheckRemoteURL_ExactEntry(t *testing.T) {
	p := Policy{Enabled: true, AllowedHosts: []string{"GAR.t52.test"}}
	require.NoError(t, p.CheckRemoteURL("https://gar.t52.test/p/r"))
	require.Error(t, p.CheckRemoteURL("https://sub.gar.t52.test/p/r"))
	require.Error(t, p.CheckRemoteURL("https://t52.test/p/r"))
}

func TestConfigure_InvalidEntries(t *testing.T) {
	restorePolicy(t)
	_, err := Configure(defaultPolicy())
	require.NoError(t, err)

	for _, tt := range []struct{ entry, reason string }{
		{"*", "wildcard"},
		{"*.dev", "wildcard"},
		{"*.", "wildcard"},
		{"10.0.0.1", "IP address"},
		{"[::1]", "IP address"},
		{"https://x.pkg.dev", "not a URL"},
		{"x.pkg.dev:443", "port"},
		{"", "empty"},
		{"   ", "empty"},
		{"a.*.pkg.dev", "invalid characters"},
		{"x.pkg.dev.", "invalid characters"},
		{"ｅvil.pkg.dev", "invalid characters"},
		{"*.0x7f.1", "IP address"},
	} {
		t.Run(tt.entry, func(t *testing.T) {
			warnings, err := Configure(Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", tt.entry}})
			require.Error(t, err)
			require.Nil(t, warnings)
			require.Contains(t, err.Error(), `"`+tt.entry+`"`, "the error names the entry")
			require.Contains(t, err.Error(), tt.reason)
			// A rejected list leaves the previous policy in place.
			require.Equal(t, defaultPolicy(), Current())
		})
	}
}

func TestConfigure_NormalizesEntries(t *testing.T) {
	restorePolicy(t)
	_, err := Configure(Policy{Enabled: true, AllowedHosts: []string{" *.PKG.dev ", "Gar.T52.test"}})
	require.NoError(t, err)
	got := Current()
	require.Equal(t, []string{"*.pkg.dev", "gar.t52.test"}, got.AllowedHosts)

	// Current hands out a copy.
	got.AllowedHosts[0] = "*.attacker.example"
	require.Equal(t, []string{"*.pkg.dev", "gar.t52.test"}, Current().AllowedHosts)
}

func TestConfigure_EmptyListAllowsNothing(t *testing.T) {
	restorePolicy(t)
	for _, hosts := range [][]string{nil, {}} {
		warnings, err := Configure(Policy{Enabled: true, AllowedHosts: hosts})
		require.NoError(t, err)
		require.Empty(t, warnings)
		p := Current()
		err = p.CheckRemoteURL("https://europe-west1-docker.pkg.dev/p/r")
		require.Error(t, err)
		require.Contains(t, err.Error(), "outbound.cloud_auth.gcp.allowed_hosts")
		require.False(t, p.AllowsRequest(mustURL(t, "https://europe-west1-docker.pkg.dev/v2/")))
	}
}

func TestConfigure_WideWildcardWarns(t *testing.T) {
	restorePolicy(t)
	for _, tt := range []struct {
		entry string
		warns bool
	}{
		{"*.pkg.dev", false},
		{"*.europe-west1-docker.pkg.dev", false},
		{"*.googleapis.com", false},
		{"*.storage.googleapis.com", false},
		{"europe-west1-docker.pkg.dev", false},
		{"gar.t52.test", false},
		{"*.example.com", true},
		{"*.evilpkg.dev", true},
		{"*.pkg.dev.attacker.example", true},
	} {
		t.Run(tt.entry, func(t *testing.T) {
			warnings, err := Configure(Policy{Enabled: true, AllowedHosts: []string{tt.entry}})
			require.NoError(t, err)
			if !tt.warns {
				require.Empty(t, warnings)
				return
			}
			require.Len(t, warnings, 1)
			require.Contains(t, warnings[0], tt.entry)
			require.Contains(t, warnings[0], "outbound.cloud_auth.gcp.allowed_hosts")
		})
	}
}

func TestAllowsRequest_PerRequestHost(t *testing.T) {
	p := Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev", "gar.t52.test"}}
	for _, tt := range []struct {
		url  string
		want bool
	}{
		{"https://europe-west1-docker.pkg.dev/v2/p/r/manifests/1", true},
		{"https://europe-west1-docker.pkg.dev:443/v2/", true},
		{"https://gar.t52.test/token?scope=x", true},
		{"https://static.example/crates/serde/1.0.0/download", false},
		{"https://attacker.example/x", false},
		{"https://sub.gar.t52.test/x", false},
		{"https://europe-west1-docker.pkg.dev:8443/v2/", false},
		{"http://europe-west1-docker.pkg.dev/v2/", false},
		{"https://user:pw@europe-west1-docker.pkg.dev/v2/", false},
		{"https://169.254.169.254/computeMetadata/v1/", false},
		{"https://pkg.dev/x", false},
	} {
		t.Run(tt.url, func(t *testing.T) {
			require.Equal(t, tt.want, p.AllowsRequest(mustURL(t, tt.url)))
		})
	}
	require.False(t, p.AllowsRequest(nil))
	require.False(t, p.AllowsRequest(&url.URL{Scheme: "https", Opaque: "x.pkg.dev"}))
}

func TestCheckRemoteURL_ReasonsNeverEchoTheURL(t *testing.T) {
	p := defaultPolicy()
	err := p.CheckRemoteURL("https://user:t52-secret@x.pkg.dev/p/r")
	require.Error(t, err)
	require.False(t, strings.Contains(err.Error(), "t52-secret"), err.Error())
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u
}
