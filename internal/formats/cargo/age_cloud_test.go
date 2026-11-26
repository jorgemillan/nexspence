package cargo_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// CA32, PD2: the age policy's index lookup on a gcp repository whose token
// cannot be had answers the fixed 502, not the lookup's error.
func TestCargo_AgePolicy_Cloud_TokenUnavailable(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	rec := cloudUpstream(t, cargoRegistry(cloudDLHost), cloudDLHost)

	requireUpstreamAuthFailed(t, cargoCloudGet(t, true, 7*24*3600, cargoDownload))
	require.Empty(t, rec.all(), "nothing reaches the upstream")
}
