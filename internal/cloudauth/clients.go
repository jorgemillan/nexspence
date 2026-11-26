package cloudauth

import (
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// The clients that fetch a token are not the proxies' upstream clients. They
// carry no netguard: the metadata server sits on a link-local address that
// netguard rightly blocks for every proxy, and opening allowed_internal_cidrs
// to reach it would open it to every remote_url too. They never read a
// repository's proxy_config: where the token comes from is the operator's
// environment, not something a repository can choose.

var (
	stsOnce      sync.Once
	stsHTTP      *http.Client
	metadataOnce sync.Once
	metadataHTTP *http.Client
)

// stsClient reaches the STS and oauth2 token endpoints (external_account,
// authorized_user, service account keys) through the server-wide forward
// proxy, or the environment's when none is configured.
func stsClient() *http.Client {
	stsOnce.Do(func() {
		stsHTTP = &http.Client{
			Timeout: fetchTimeout,
			Transport: &http.Transport{
				Proxy:                 stsProxy,
				DialContext:           (&net.Dialer{Timeout: fetchTimeout}).DialContext,
				ForceAttemptHTTP2:     true,
				TLSHandshakeTimeout:   fetchTimeout,
				ResponseHeaderTimeout: fetchTimeout,
				MaxIdleConns:          4,
				IdleConnTimeout:       90 * time.Second,
			},
		}
	})
	return stsHTTP
}

// stsProxy resolves the forward proxy per request from the installed policy,
// so a Configure after the first fetch still applies. Credentials are added
// the way repoproxy adds proxy.username/password. socks5_proxy is not used.
func stsProxy(req *http.Request) (*url.URL, error) {
	s := Current().Proxy
	if s.HTTPProxy == "" && s.HTTPSProxy == "" {
		return httpproxy.FromEnvironment().ProxyFunc()(req.URL)
	}
	cfg := &httpproxy.Config{HTTPProxy: s.HTTPProxy, HTTPSProxy: s.HTTPSProxy, NoProxy: s.NoProxy}
	u, err := cfg.ProxyFunc()(req.URL)
	if err != nil || u == nil {
		return u, err
	}
	if u.User == nil && (s.Username != "" || s.Password != "") {
		u.User = url.UserPassword(s.Username, s.Password)
	}
	return u, nil
}

// metadataClient talks to the metadata server directly: no proxy, no netguard.
func metadataClient() *http.Client {
	metadataOnce.Do(func() {
		metadataHTTP = &http.Client{
			Transport: &http.Transport{
				Proxy:                 nil,
				DialContext:           (&net.Dialer{Timeout: probeTimeout}).DialContext,
				ResponseHeaderTimeout: fetchTimeout,
				MaxIdleConns:          4,
				IdleConnTimeout:       90 * time.Second,
			},
		}
	})
	return metadataHTTP
}
