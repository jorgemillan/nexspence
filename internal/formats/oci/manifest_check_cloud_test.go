package oci_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// A gcp proxy whose cache cannot take a fetched manifest (a full quota) passes
// it through only if the upstream serves the same bytes by digest
// (manifestAvailableUpstream, through FetchUpstreamOnce). That check takes the
// cloud token through the realm like any other registry request. When the
// token is lost before it, nothing is sent, the check fails as it fails for a
// digest the upstream does not have, and nothing of the token source's error
// reaches the client.

var ociCloudBasic = "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2accesstoken:t52-tok-1"))

const ociCloudTagPath = "/v2/" + cloudGARImage + "/manifests/1"

func fullQuotaManifestGet(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	repo := cloudOCIRepo()
	quota := int64(0)
	repo.QuotaBytes = &quota
	r, _ := setupWithDeps(repo)
	req := httptest.NewRequest(http.MethodGet, "/repository/t52-gar"+ociCloudTagPath, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// CA3: the digest check carries the Bearer the realm gave for the cloud
// credential, like the tag fetch before it.
func TestCloudAuth_FullQuotaDigestCheckCarriesToken(t *testing.T) {
	gar := useCloudGAR(t)
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{})

	w := fullQuotaManifestGet(t)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, cloudManifest, w.Body.String())

	digestPath := "/v2/" + cloudGARImage + "/manifests/" + digest(cloudManifest)
	checked := false
	for i, h := range gar.recorded() {
		switch {
		case h.path == "/v2/token":
			assert.Equal(t, ociCloudBasic, h.auth, "hop %d: the realm gets the cloud credential", i)
		case h.path == digestPath && h.auth == cloudGARBearer:
			checked = true
		default:
			assert.False(t, strings.HasPrefix(h.auth, "Basic "), "hop %d %s", i, h.path)
		}
	}
	assert.True(t, checked, "the digest check reached the upstream with the Bearer: %+v", gar.recorded())
}

// CA32: the token is lost after the tag fetch. The digest check sends
// nothing, and the answer is the one for a digest the upstream does not
// serve, without the token source's error.
func TestCloudAuth_FullQuotaDigestCheckTokenLost(t *testing.T) {
	gar := useCloudGAR(t)
	// Short-lived tokens: every request asks the source again.
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Lifetime: time.Nanosecond})
	repoproxy.UpstreamClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := gar.RoundTrip(req)
		if err == nil && req.URL.Path == ociCloudTagPath && resp.StatusCode == http.StatusOK {
			tokens.SetFailing(true)
		}
		return resp, err
	})}

	w := fullQuotaManifestGet(t)
	assert.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "t52-detail")
	hops := gar.recorded()
	require.NotEmpty(t, hops)
	last := hops[len(hops)-1]
	assert.Equal(t, ociCloudTagPath, last.path, "nothing is sent after the token is lost: %+v", hops)
	assert.Equal(t, cloudGARBearer, last.auth)
}
