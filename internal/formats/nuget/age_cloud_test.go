package nuget_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// CA32, PD2: the age-policy lookups of a gcp NuGet proxy whose token cannot
// be had answer 502 with exactly the fixed message, not the lookup's error.

const ngCloudNupkg = "/v3-flatcontainer/contoso.lib/2.0.0/contoso.lib.2.0.0.nupkg"

// The registration lookup, the first one of versionAgeAllowed.
func TestNuGet_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, nugetIndex)

	requireUpstreamAuthFailed(t, nugetCloudRepoGet(t, true, 7*24*3600, ngCloudNupkg))
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}

// The flat container lookup for a version the registration does not list,
// when the token stops being available after the registration was read.
func TestNuGet_AgePolicy_Cloud_TokenLostBeforeFlatIndex(t *testing.T) {
	// Short-lived tokens: every lookup asks the source again.
	tokens := cloudauthtest.FakeTokens(t, cloudauthtest.Options{Lifetime: time.Nanosecond})
	hive := cloudRemote + "/v3/registration/"
	rec := cloudUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case nugetServiceIndex:
			fmt.Fprintf(w, `{"version":"3.0.0","resources":[{"@id":%q,"@type":"RegistrationsBaseUrl/3.6.0"}]}`, hive)
		case "/v3/registration/contoso.lib/index.json":
			tokens.SetFailing(true)
			fmt.Fprintf(w, `{"items":[{"items":[{"catalogEntry":{"version":"1.0.0","published":%q}}]}]}`,
				time.Now().Add(-400*24*time.Hour).UTC().Format(time.RFC3339))
		default:
			http.NotFound(w, r)
		}
	})

	requireUpstreamAuthFailed(t, nugetCloudRepoGet(t, true, 7*24*3600, ngCloudNupkg))
	var paths []string
	for _, h := range rec.all() {
		paths = append(paths, h.path)
	}
	require.Equal(t, []string{nugetServiceIndex, "/v3/registration/contoso.lib/index.json"}, paths,
		"the flat container is never asked for")
}
