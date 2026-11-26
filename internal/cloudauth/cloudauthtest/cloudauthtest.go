// Package cloudauthtest lets tests in other packages install a cloudauth
// policy and a fake token source, and reach an HTTPS upstream by a real host
// name on port 443. Everything it installs is undone with t.Cleanup. The
// state is process-wide: tests that use it must not run in parallel.
package cloudauthtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
)

// Configure installs p as the cloudauth policy for the rest of the test and
// puts the previous one back on cleanup.
func Configure(t testing.TB, p cloudauth.Policy) {
	t.Helper()
	prev := cloudauth.Current()
	if _, err := cloudauth.Configure(p); err != nil {
		t.Fatalf("cloudauthtest: configure policy: %v", err)
	}
	t.Cleanup(func() {
		if _, err := cloudauth.Configure(prev); err != nil {
			t.Errorf("cloudauthtest: restore policy: %v", err)
		}
	})
}

// Options shapes the fake token source.
type Options struct {
	// Lifetime of each token issued. Zero means one hour.
	Lifetime time.Duration
	// Failing starts the source failing with "t52-detail-<n>".
	Failing bool
	// Hanging starts the source blocked until Release.
	Hanging bool
}

// Tokens is a fake ADC token source. It issues t52-tok-<n> (n counts the
// tokens issued), fails with an error naming t52-detail-<n> (n counts the
// fetches), or blocks until released. Its behavior can change mid-test.
type Tokens struct {
	mu       sync.Mutex
	fetches  int
	issued   int
	lifetime time.Duration
	failing  bool
	hang     chan struct{}
}

// FakeTokens installs a fake token source in place of the process's ADC,
// with an empty token cache, and removes it on cleanup. Blocked fetches are
// released on cleanup too.
func FakeTokens(t testing.TB, opts Options) *Tokens {
	t.Helper()
	k := &Tokens{lifetime: opts.Lifetime, failing: opts.Failing}
	if k.lifetime == 0 {
		k.lifetime = time.Hour
	}
	if opts.Hanging {
		k.hang = make(chan struct{})
	}
	restore := cloudauth.SetTokenSourceForTest(k)
	t.Cleanup(func() {
		k.Release()
		restore()
	})
	return k
}

// Token implements oauth2.TokenSource.
func (k *Tokens) Token() (*oauth2.Token, error) {
	k.mu.Lock()
	k.fetches++
	n := k.fetches
	hang := k.hang
	k.mu.Unlock()

	if hang != nil {
		<-hang
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failing {
		return nil, fmt.Errorf("cloudauthtest: metadata answered 500: t52-detail-%d", n)
	}
	k.issued++
	return &oauth2.Token{
		AccessToken: fmt.Sprintf("t52-tok-%d", k.issued),
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(k.lifetime),
	}, nil
}

// Fetches is how many times a token was asked for.
func (k *Tokens) Fetches() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fetches
}

// SetFailing switches between issuing tokens and failing.
func (k *Tokens) SetFailing(failing bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failing = failing
}

// Hang makes the next fetches block until Release.
func (k *Tokens) Hang() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.hang == nil {
		k.hang = make(chan struct{})
	}
}

// Release unblocks every fetch waiting in Hang and stops hanging.
func (k *Tokens) Release() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.hang != nil {
		close(k.hang)
		k.hang = nil
	}
}

// NewTLSUpstream starts handler over HTTPS with a certificate for hosts,
// signed by a CA made for this test. The returned client trusts that CA and
// dials "<host>:443" for any of hosts to the server, so a test can use real
// host names (gar.t52.test) on the default port instead of 127.0.0.1:<port>.
// Any other address is refused: the client never reaches the network.
func NewTLSUpstream(t testing.TB, handler http.Handler, hosts []string) (*httptest.Server, *http.Client) {
	t.Helper()
	caCert, caKey := newCA(t)
	leaf := newLeaf(t, caCert, caKey, hosts)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	routes := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		routes[strings.ToLower(net.JoinHostPort(h, "443"))] = true
	}
	target := srv.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !routes[strings.ToLower(addr)] {
				return nil, fmt.Errorf("cloudauthtest: no route to %s", addr)
			}
			return dialer.DialContext(ctx, network, target)
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return srv, &http.Client{Transport: tr}
}

func newCA(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("cloudauthtest: CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "t52 test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cloudauthtest: CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("cloudauthtest: parse CA certificate: %v", err)
	}
	return cert, key
}

func newLeaf(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey, hosts []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("cloudauthtest: leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "t52 upstream"},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("cloudauthtest: leaf certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key}
}
