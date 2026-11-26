// Package cloudauth gives the server a cloud identity for outbound requests
// without storing a secret: it takes an access token from the process's
// Application Default Credentials (GKE Workload Identity, a workload identity
// federation file, gcloud credentials on a workstation) and decides which
// hosts may receive it.
//
// The operator enables a provider and lists the hosts its token may go to
// (outbound.cloud_auth.<provider>). Configure installs that policy once at
// startup; nothing here touches the network until the first Token call.
package cloudauth

import (
	"fmt"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/nexspence-oss/nexspence/internal/logger"
)

// ProxySettings is the server-wide forward proxy (proxy.* in the config). The
// token endpoints that live on the internet (STS, oauth2) are reached through
// it; the metadata server never is.
type ProxySettings struct {
	HTTPProxy  string
	HTTPSProxy string
	NoProxy    string
	Username   string
	Password   string
}

// Policy is the operator's decision for the GCP provider: whether a proxy may
// use it at all and which hosts may receive its token.
type Policy struct {
	Enabled bool
	// AllowedHosts are exact host names or "*.<suffix>" wildcards with at
	// least two labels in the suffix. An empty list allows nothing.
	AllowedHosts []string
	Proxy        ProxySettings
}

var current atomic.Pointer[Policy]

// Configure validates p and installs it. Every AllowedHosts entry is checked
// before anything is applied, so a typo leaves the previous policy in place.
// The error names the offending entry; warnings name wildcards wide enough to
// reach hosts outside Google. Entries are stored lowercased and trimmed.
func Configure(p Policy) (warnings []string, err error) {
	hosts := make([]string, 0, len(p.AllowedHosts))
	for _, raw := range p.AllowedHosts {
		entry, verr := validateEntry(raw)
		if verr != nil {
			return nil, fmt.Errorf("entry %q: %w", raw, verr)
		}
		hosts = append(hosts, entry)
		if w := wideWildcardWarning(entry); w != "" {
			warnings = append(warnings, w)
		}
	}
	p.AllowedHosts = hosts
	current.Store(&p)
	return warnings, nil
}

// Current returns the installed policy. The zero Policy (provider disabled,
// no host allowed) is returned before Configure runs.
func Current() Policy {
	p := current.Load()
	if p == nil {
		return Policy{}
	}
	out := *p
	out.AllowedHosts = append([]string(nil), p.AllowedHosts...)
	return out
}

var cloudLog atomic.Pointer[zap.SugaredLogger]

// SetLogger installs the logger token failures are reported through. nil
// restores the default, which discards. Intended to be called once from
// server startup, like repoproxy.SetLogger.
func SetLogger(l logger.Logger) {
	cloudLog.Store(l)
}

func cloudLogger() logger.Logger {
	if l := cloudLog.Load(); l != nil {
		return l
	}
	return zap.NewNop().Sugar()
}
