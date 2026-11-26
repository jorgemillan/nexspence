package cloudauth_test

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/cloudauth/cloudauthtest"
)

// The helpers other packages rely on behave as documented. cloudauthtest has
// no tests of its own (it is test scaffolding); they live here.

func TestCloudauthtest_ConfigureRestores(t *testing.T) {
	before := cloudauth.Current()
	t.Run("inner", func(t *testing.T) {
		cloudauthtest.Configure(t, cloudauth.Policy{Enabled: true, AllowedHosts: []string{"gar.t52.test"}})
		require.True(t, cloudauth.Current().Enabled)
		require.Equal(t, []string{"gar.t52.test"}, cloudauth.Current().AllowedHosts)
	})
	require.Equal(t, before, cloudauth.Current())
}

func TestCloudauthtest_FakeTokens(t *testing.T) {
	k := cloudauthtest.FakeTokens(t, cloudauthtest.Options{})
	tok, err := cloudauth.Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok)
	tok, err = cloudauth.Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "t52-tok-1", tok, "cached by cloudauth")
	require.Equal(t, 1, k.Fetches())

	k.SetFailing(true)
	direct, err := k.Token()
	require.Nil(t, direct)
	require.ErrorContains(t, err, "t52-detail-2")

	k.SetFailing(false)
	k.Hang()
	done := make(chan string)
	go func() {
		tok, _ := k.Token()
		done <- tok.AccessToken
	}()
	k.Release()
	require.Equal(t, "t52-tok-2", <-done)
}

func TestCloudauthtest_FakeTokensFailing(t *testing.T) {
	cloudauthtest.FakeTokens(t, cloudauthtest.Options{Failing: true})
	_, err := cloudauth.Token(context.Background())
	require.ErrorIs(t, err, cloudauth.ErrUnavailable)
	require.NotContains(t, err.Error(), "t52-detail-")
}

func TestCloudauthtest_NewTLSUpstream(t *testing.T) {
	_, client := cloudauthtest.NewTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host)
	}), []string{"gar.t52.test", "sub.gar.t52.test"})

	for _, host := range []string{"gar.t52.test", "sub.gar.t52.test"} {
		resp, err := client.Get("https://" + host + "/v2/")
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, host, string(body))
	}

	for _, raw := range []string{"https://attacker.example/", "https://gar.t52.test:8443/"} {
		resp, err := client.Get(raw)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.ErrorContains(t, err, "no route")
	}
}
