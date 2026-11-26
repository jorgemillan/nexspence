package conda_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// CA32, PD2: the age policy's repodata.json lookup on a gcp repository whose
// token cannot be had answers the fixed 502, not the lookup's error.
func TestConda_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, condaIndex)
	repo := proxyRepo("t52-conda", cloudRemote)
	repo.ProxyConfig["remote_auth"] = "gcp"
	repo.ProxyConfig["minimum_package_age"] = 7 * 24 * 3600

	w := httptest.NewRecorder()
	setup(repo).ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/repository/t52-conda/linux-64/numpy-1.24.0-py311_0.conda", nil))
	requireUpstreamAuthFailed(t, w)
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
