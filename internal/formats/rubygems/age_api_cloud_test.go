package rubygems_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// The JSON API lookup of the age policy (apiTimes, through FetchUpstreamOnce)
// dates an /info whose lines carry no created_at. For a gcp proxy it carries
// the Google access token like /info and the download. When the token is lost
// after /info, its error is swallowed, as any API failure is, nothing more is
// sent, and the download answers the fixed 502 (PD2).

var gemsCloudCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

// undatedRack is rackGem as an /info without created_at and a JSON API that
// dates it.
func undatedRack() map[string]fakeGem {
	g := rackGem()
	g.infoDates = false
	return map[string]fakeGem{"rack": g}
}

// serveUndatedRack answers /info/rack, the JSON API and the .gem, recording
// the Authorization of each request; afterInfo runs once /info is answered.
func serveUndatedRack(auths *[]string, mu *sync.Mutex, afterInfo func()) http.HandlerFunc {
	g := undatedRack()["rack"]
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*auths = append(*auths, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		switch {
		case r.URL.Path == "/info/rack":
			_, _ = w.Write([]byte(g.infoBody()))
			afterInfo()
		case r.URL.Path == "/api/v1/versions/rack.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(g.apiBody())
		case strings.HasPrefix(r.URL.Path, "/gems/"):
			_, _ = w.Write([]byte("gem-bytes"))
		default:
			http.NotFound(w, r)
		}
	}
}

// CA3: /info, the JSON API lookup and the .gem all carry the cloud credential.
func TestRubyGems_AgePolicy_Cloud_APILookupCarriesToken(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	var mu sync.Mutex
	var auths []string
	rec := cloudUpstream(t, serveUndatedRack(&auths, &mu, func() {}))
	repo := gemsProxyRepo("t52-gems", cloudRemote, 7*24*3600)
	repo.ProxyConfig["remote_auth"] = "gcp"
	r, _ := setup(repo)

	w := get(r, "/repository/t52-gems/gems/rack-3.1.0.gem")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []string{"/info/rack", "/api/v1/versions/rack.json", "/gems/rack-3.1.0.gem"}, rec.all())
	mu.Lock()
	defer mu.Unlock()
	for _, a := range auths {
		assert.True(t, strings.HasSuffix(a, " "+gemsCloudCredential), a)
	}
}

// CA32: the token is lost after /info. The JSON API lookup sends nothing and
// is swallowed; the .gem answers the fixed 502 and sends nothing either.
func TestRubyGems_AgePolicy_Cloud_TokenLostBeforeAPILookup(t *testing.T) {
	// Short-lived tokens: every request asks the source again.
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Lifetime: time.Nanosecond})
	var mu sync.Mutex
	var auths []string
	rec := cloudUpstream(t, serveUndatedRack(&auths, &mu, func() { tokens.SetFailing(true) }))
	repo := gemsProxyRepo("t52-gems", cloudRemote, 7*24*3600)
	repo.ProxyConfig["remote_auth"] = "gcp"
	r, _ := setup(repo)

	requireUpstreamAuthFailed(t, get(r, "/repository/t52-gems/gems/rack-3.1.0.gem"))
	require.Equal(t, []string{"/info/rack"}, rec.all(), "nothing after /info reaches the upstream")
}
