package service_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/repository"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

const garURL = "https://europe-west1-docker.pkg.dev/t52-project/t52-docker"

// gcpEnabled is the provider switched on with the server's default host list.
var gcpEnabled = cloudauth.Policy{Enabled: true, AllowedHosts: []string{"*.pkg.dev"}}

func cloudAuthSvc(repos *testutil.RepoRepo, policy cloudauth.Policy) *service.RepositoryService {
	return newRepoSvcFull(repos, testutil.NewBlobStoreRepo(), testutil.NewCleanupPolicyRepo()).
		WithCloudAuth(func() cloudauth.Policy { return policy })
}

// seededGCPProxy returns a stored docker proxy that authenticates with GCP.
func seededGCPProxy() *domain.Repository {
	return &domain.Repository{
		ID: "g1", Name: "gar-proxy", Format: domain.FormatDocker, Type: domain.TypeProxy,
		Online: true, Description: "before",
		ProxyConfig: map[string]any{
			"remote_url":         garURL,
			domain.RemoteAuthKey: domain.RemoteAuthGCP,
		},
	}
}

// deepCopy clones the parts of a repository an update could mutate in place,
// so "nothing changed" compares against what was stored before the call.
func deepCopy(r *domain.Repository) domain.Repository {
	out := *r
	out.ProxyConfig = deepCopyMap(r.ProxyConfig)
	out.FormatConfig = deepCopyMap(r.FormatConfig)
	out.HTTPConfig = deepCopyMap(r.HTTPConfig)
	out.CleanupPolicyIDs = append([]string(nil), r.CleanupPolicyIDs...)
	if r.CleanupPolicyIDs == nil {
		out.CleanupPolicyIDs = nil
	}
	return out
}

func deepCopyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			out[k] = deepCopyMap(x)
		case []string:
			out[k] = append([]string(nil), x...)
		case []any:
			out[k] = append([]any(nil), x...)
		default:
			out[k] = v
		}
	}
	return out
}

// assertUnchanged checks that a refused update left the stored repository as
// it was: the same pointer in the fake (nothing was swapped in) holding the
// same values (nothing was written through it).
func assertUnchanged(t *testing.T, repos *testutil.RepoRepo, seeded *domain.Repository, before domain.Repository) {
	t.Helper()
	stored, err := repos.Get(context.Background(), seeded.Name)
	require.NoError(t, err)
	assert.Same(t, seeded, stored)
	assert.Equal(t, before, *stored)
}

func assertNotCreated(t *testing.T, repos *testutil.RepoRepo, name string) {
	t.Helper()
	_, err := repos.Get(context.Background(), name)
	assert.ErrorIs(t, err, repository.ErrNotFound, "a refused create must store nothing")
}

func gcpProxy(name, remoteURL string) *domain.Repository {
	return &domain.Repository{
		Name: name, Format: domain.FormatDocker, Type: domain.TypeProxy,
		ProxyConfig: map[string]any{
			"remote_url":         remoteURL,
			domain.RemoteAuthKey: domain.RemoteAuthGCP,
		},
	}
}

// CA5: with the provider off (the default) a gcp proxy is refused and the
// message names the switch.
func TestRepositoryService_Create_RemoteAuthGCP_ProviderDisabled(t *testing.T) {
	for name, svc := range map[string]func(*testutil.RepoRepo) *service.RepositoryService{
		"disabled policy": func(r *testutil.RepoRepo) *service.RepositoryService {
			return cloudAuthSvc(r, cloudauth.Policy{AllowedHosts: []string{"*.pkg.dev"}})
		},
		"no policy wired": func(r *testutil.RepoRepo) *service.RepositoryService {
			return newRepoSvcFull(r, testutil.NewBlobStoreRepo(), testutil.NewCleanupPolicyRepo())
		},
	} {
		t.Run(name, func(t *testing.T) {
			repos := testutil.NewRepoRepo()
			err := svc(repos).Create(context.Background(), gcpProxy("gar-proxy", garURL))

			require.ErrorIs(t, err, service.ErrInvalidInput)
			assert.Contains(t, err.Error(), "outbound.cloud_auth.gcp.enabled")
			assertNotCreated(t, repos, "gar-proxy")
		})
	}
}

// CA6: every deceptive host is refused at create time with a 400-class
// error; the real Artifact Registry URL, with or without :443, is accepted.
func TestRepositoryService_Create_RemoteAuthGCP_DeceptiveHosts(t *testing.T) {
	refused := []string{
		"https://attacker.example",
		"https://evil.pkg.dev.attacker.example",
		"https://pkg.dev.evil.com",
		"https://pkg.dev",
		"https://.pkg.dev",
		"https://x.pkg.dev.",
		"https://attacker.example#@x.pkg.dev",
		"https://attacker.example?.pkg.dev",
		"https://x.pkg.dev@attacker.example",
		"https://attacker.example@x.pkg.dev",
		"https://user@x.pkg.dev",
		"https://x.pkg。dev",
		"https://ｅvil.pkg.dev",
		"https://2130706433",
		"https://0x7f.1",
		"https://10.0.0.1",
		"https://[::1]",
		"https://169.254.169.254",
		"https://europe-west1-docker.pkg.dev:8443",
		"https:/x.pkg.dev",
		"http://europe-west1-docker.pkg.dev",
	}
	for _, u := range refused {
		t.Run(u, func(t *testing.T) {
			repos := testutil.NewRepoRepo()
			err := cloudAuthSvc(repos, gcpEnabled).Create(context.Background(), gcpProxy("gar-proxy", u))

			require.ErrorIs(t, err, service.ErrInvalidInput)
			assert.Contains(t, err.Error(), `proxyConfig.remote_url is not allowed for remote_auth "gcp": `)
			assertNotCreated(t, repos, "gar-proxy")
		})
	}

	for _, u := range []string{garURL, "https://europe-west1-docker.pkg.dev:443/t52-project/t52-docker"} {
		t.Run("accepted "+u, func(t *testing.T) {
			repos := testutil.NewRepoRepo()
			require.NoError(t, cloudAuthSvc(repos, gcpEnabled).Create(context.Background(), gcpProxy("gar-proxy", u)))

			stored, err := repos.Get(context.Background(), "gar-proxy")
			require.NoError(t, err)
			assert.Equal(t, domain.RemoteAuthGCP, stored.ProxyConfig[domain.RemoteAuthKey])
		})
	}
}

// CA8: an empty host list allows nothing, even the default registry.
func TestRepositoryService_Create_RemoteAuthGCP_EmptyHostListAllowsNothing(t *testing.T) {
	repos := testutil.NewRepoRepo()
	err := cloudAuthSvc(repos, cloudauth.Policy{Enabled: true, AllowedHosts: []string{}}).
		Create(context.Background(), gcpProxy("gar-proxy", garURL))

	require.ErrorIs(t, err, service.ErrInvalidInput)
	assert.Contains(t, err.Error(), "host is not in outbound.cloud_auth.gcp.allowed_hosts")
	assertNotCreated(t, repos, "gar-proxy")
}

// The reason names the rule, never the URL: a remote_url can carry userinfo.
func TestRepositoryService_Create_RemoteAuthGCP_ErrorDoesNotEchoURL(t *testing.T) {
	repos := testutil.NewRepoRepo()
	err := cloudAuthSvc(repos, gcpEnabled).
		Create(context.Background(), gcpProxy("gar-proxy", "https://deploy:hunter2@x.pkg.dev/p/r"))

	require.ErrorIs(t, err, service.ErrInvalidInput)
	assert.Contains(t, err.Error(), "userinfo is not allowed")
	assert.NotContains(t, err.Error(), "hunter2")
}

// CA7: a PUT that only moves remote_url off the allowed hosts is refused and
// leaves the stored repository exactly as it was — including the fields the
// same request tried to change before the proxy config was checked.
func TestRepositoryService_Update_RemoteAuthGCP_RemoteURLChangeRefused(t *testing.T) {
	seeded := seededGCPProxy()
	repos := testutil.NewRepoRepo(seeded)
	before := deepCopy(seeded)

	_, err := cloudAuthSvc(repos, gcpEnabled).Update(context.Background(), "gar-proxy", &domain.Repository{
		Online:      false,
		Description: "after",
		ProxyConfig: map[string]any{
			"remote_url":         "https://attacker.example",
			domain.RemoteAuthKey: domain.RemoteAuthGCP,
		},
	})

	require.ErrorIs(t, err, service.ErrInvalidInput)
	assert.Contains(t, err.Error(), "host is not in outbound.cloud_auth.gcp.allowed_hosts")
	assertUnchanged(t, repos, seeded, before)
}

func TestRepositoryService_Update_RemoteAuthGCP_ProviderDisabled(t *testing.T) {
	seeded := seededGCPProxy()
	repos := testutil.NewRepoRepo(seeded)
	before := deepCopy(seeded)

	_, err := cloudAuthSvc(repos, cloudauth.Policy{}).Update(context.Background(), "gar-proxy", &domain.Repository{
		Online:      true,
		ProxyConfig: deepCopyMap(seeded.ProxyConfig),
	})

	require.ErrorIs(t, err, service.ErrInvalidInput)
	assert.Contains(t, err.Error(), "outbound.cloud_auth.gcp.enabled")
	assertUnchanged(t, repos, seeded, before)
}

// weirdRemoteAuth are the values R7 refuses on a proxy: reserved providers,
// other spellings of gcp and every non-string JSON type.
var weirdRemoteAuth = map[string]any{
	"aws":         "aws",
	"azure":       "azure",
	"basic":       "basic",
	"upper GCP":   "GCP",
	"padded gcp":  " gcp ",
	"foo":         "foo",
	"null":        nil,
	"false":       false,
	"number":      float64(1),
	"empty obj":   map[string]any{},
	"string list": []any{"gcp"},
}

// CA9: anything but the exact string "gcp" is refused on create and update.
func TestRepositoryService_RemoteAuth_WeirdValuesRefused(t *testing.T) {
	for name, v := range weirdRemoteAuth {
		t.Run("create "+name, func(t *testing.T) {
			repos := testutil.NewRepoRepo()
			r := gcpProxy("gar-proxy", garURL)
			r.ProxyConfig[domain.RemoteAuthKey] = v

			err := cloudAuthSvc(repos, gcpEnabled).Create(context.Background(), r)

			require.ErrorIs(t, err, service.ErrInvalidInput)
			assert.Contains(t, err.Error(), `proxyConfig.remote_auth must be "gcp" or absent`)
			assertNotCreated(t, repos, "gar-proxy")
		})
		t.Run("update "+name, func(t *testing.T) {
			seeded := seededGCPProxy()
			repos := testutil.NewRepoRepo(seeded)
			before := deepCopy(seeded)

			_, err := cloudAuthSvc(repos, gcpEnabled).Update(context.Background(), "gar-proxy", &domain.Repository{
				Online:      true,
				Description: "after",
				ProxyConfig: map[string]any{"remote_url": garURL, domain.RemoteAuthKey: v},
			})

			require.ErrorIs(t, err, service.ErrInvalidInput)
			assert.Contains(t, err.Error(), `proxyConfig.remote_auth must be "gcp" or absent`)
			assertUnchanged(t, repos, seeded, before)
		})
	}
}

// CA9: an absent or empty remote_auth keeps today's behavior, even with the
// provider off.
func TestRepositoryService_RemoteAuth_AbsentOrEmptyIsToday(t *testing.T) {
	for name, pc := range map[string]map[string]any{
		"absent": {"remote_url": "https://repo1.maven.org/maven2/"},
		"empty":  {"remote_url": "https://repo1.maven.org/maven2/", domain.RemoteAuthKey: ""},
	} {
		t.Run(name, func(t *testing.T) {
			repos := testutil.NewRepoRepo()
			svc := cloudAuthSvc(repos, cloudauth.Policy{})
			require.NoError(t, svc.Create(context.Background(), &domain.Repository{
				Name: "maven-proxy", Format: domain.FormatMaven2, Type: domain.TypeProxy, ProxyConfig: pc,
			}))
			_, err := svc.Update(context.Background(), "maven-proxy", &domain.Repository{
				Online: true, ProxyConfig: deepCopyMap(pc),
			})
			require.NoError(t, err)
		})
	}
}

// CA9 / R7: remote_auth only means something on a proxy.
func TestRepositoryService_RemoteAuth_HostedAndGroupRefused(t *testing.T) {
	member := testutil.SimpleRepo("raw-a", "raw")
	cases := map[string]*domain.Repository{
		"hosted": {Name: "raw-hosted", Format: domain.FormatRaw, Type: domain.TypeHosted},
		"group": {
			Name: "raw-group", Format: domain.FormatRaw, Type: domain.TypeGroup,
			FormatConfig: map[string]any{"member_names": []string{"raw-a"}},
		},
	}
	for kind, tmpl := range cases {
		for _, v := range []any{domain.RemoteAuthGCP, "aws", nil} {
			t.Run(fmt.Sprintf("create %s %v", kind, v), func(t *testing.T) {
				repos := testutil.NewRepoRepo(member)
				r := deepCopy(tmpl)
				r.ProxyConfig = map[string]any{domain.RemoteAuthKey: v}

				err := cloudAuthSvc(repos, gcpEnabled).Create(context.Background(), &r)

				require.ErrorIs(t, err, service.ErrInvalidInput)
				assert.Contains(t, err.Error(), "proxyConfig.remote_auth is only valid on proxy repositories")
				assertNotCreated(t, repos, tmpl.Name)
			})
			t.Run(fmt.Sprintf("update %s %v", kind, v), func(t *testing.T) {
				seeded := deepCopy(tmpl)
				seeded.Online = true
				repos := testutil.NewRepoRepo(member, &seeded)
				before := deepCopy(&seeded)

				_, err := cloudAuthSvc(repos, gcpEnabled).Update(context.Background(), tmpl.Name, &domain.Repository{
					Online:      false,
					Description: "after",
					ProxyConfig: map[string]any{domain.RemoteAuthKey: v},
				})

				require.ErrorIs(t, err, service.ErrInvalidInput)
				assert.Contains(t, err.Error(), "proxyConfig.remote_auth is only valid on proxy repositories")
				assertUnchanged(t, repos, &seeded, before)
			})
		}
	}
}

// CA29 (a): a gcp proxy cannot also carry Basic credentials.
func TestRepositoryService_Create_RemoteAuthGCP_WithBasicCredentials(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"username": {"remote_username": "deploy"},
		"password": {"remote_password": "s3cret"},
	} {
		t.Run(name, func(t *testing.T) {
			repos := testutil.NewRepoRepo()
			r := gcpProxy("gar-proxy", garURL)
			for k, v := range extra {
				r.ProxyConfig[k] = v
			}

			err := cloudAuthSvc(repos, gcpEnabled).Create(context.Background(), r)

			require.ErrorIs(t, err, service.ErrInvalidInput)
			assert.Contains(t, err.Error(),
				`remote_auth "gcp" cannot be combined with remote_username or remote_password: send remote_password: "" and remove remote_username`)
			assertNotCreated(t, repos, "gar-proxy")
		})
	}
}

// An empty Basic field is no credential: the UI and API clients may send them.
func TestRepositoryService_Create_RemoteAuthGCP_EmptyBasicFieldsAccepted(t *testing.T) {
	repos := testutil.NewRepoRepo()
	r := gcpProxy("gar-proxy", garURL)
	r.ProxyConfig["remote_username"] = ""
	r.ProxyConfig["remote_password"] = ""

	require.NoError(t, cloudAuthSvc(repos, gcpEnabled).Create(context.Background(), r))
}

// seededBasicProxy is a docker proxy with stored upstream Basic credentials.
func seededBasicProxy() *domain.Repository {
	return &domain.Repository{
		ID: "b1", Name: "gar-proxy", Format: domain.FormatDocker, Type: domain.TypeProxy,
		Online: true, Description: "before",
		ProxyConfig: map[string]any{
			"remote_url":      garURL,
			"remote_username": "oauth2accesstoken",
			"remote_password": "long-lived-token",
		},
	}
}

// CA29 (b): switching a Basic proxy to gcp while omitting remote_password
// keeps the stored password through the merge, so it is refused and nothing
// changes.
func TestRepositoryService_Update_BasicToGCP_OmittedPasswordRefused(t *testing.T) {
	seeded := seededBasicProxy()
	repos := testutil.NewRepoRepo(seeded)
	before := deepCopy(seeded)

	_, err := cloudAuthSvc(repos, gcpEnabled).Update(context.Background(), "gar-proxy", &domain.Repository{
		Online:      false,
		Description: "after",
		ProxyConfig: map[string]any{
			"remote_url":          garURL,
			domain.RemoteAuthKey:  domain.RemoteAuthGCP,
			"remote_password_set": true,
		},
	})

	require.ErrorIs(t, err, service.ErrInvalidInput)
	assert.Contains(t, err.Error(), `send remote_password: ""`)
	assertUnchanged(t, repos, seeded, before)
}

// CA29 (c): clearing the password and dropping the username switches cleanly.
func TestRepositoryService_Update_BasicToGCP_ClearedCredentialsAccepted(t *testing.T) {
	repos := testutil.NewRepoRepo(seededBasicProxy())

	got, err := cloudAuthSvc(repos, gcpEnabled).Update(context.Background(), "gar-proxy", &domain.Repository{
		Online: true,
		ProxyConfig: map[string]any{
			"remote_url":         garURL,
			domain.RemoteAuthKey: domain.RemoteAuthGCP,
			"remote_password":    "",
		},
	})

	require.NoError(t, err)
	assert.Equal(t, domain.RemoteAuthGCP, got.ProxyConfig[domain.RemoteAuthKey])
	assert.NotContains(t, got.ProxyConfig, "remote_username")
	assert.NotContains(t, got.ProxyConfig, "remote_password")
	redacted := domain.RedactedRepository(*got)
	assert.NotContains(t, redacted.ProxyConfig, "remote_password_set")
}

// CA30 (a): remote_auth follows the non-secret proxyConfig keys, so a PUT
// whose proxyConfig leaves it out removes it — even with the provider off.
func TestRepositoryService_Update_ProxyConfigWithoutRemoteAuthDropsIt(t *testing.T) {
	repos := testutil.NewRepoRepo(seededGCPProxy())

	got, err := cloudAuthSvc(repos, cloudauth.Policy{}).Update(context.Background(), "gar-proxy", &domain.Repository{
		Online:      true,
		ProxyConfig: map[string]any{"remote_url": garURL},
	})

	require.NoError(t, err)
	assert.NotContains(t, got.ProxyConfig, domain.RemoteAuthKey)
}

// CA30 (b): a PUT without proxyConfig (and PATCH, which never sends one)
// leaves remote_auth alone and is not re-validated against the policy.
func TestRepositoryService_Update_WithoutProxyConfigKeepsRemoteAuth(t *testing.T) {
	repos := testutil.NewRepoRepo(seededGCPProxy())

	got, err := cloudAuthSvc(repos, cloudauth.Policy{}).Update(context.Background(), "gar-proxy", &domain.Repository{
		Online:      false,
		Description: "after",
	})

	require.NoError(t, err)
	assert.Equal(t, domain.RemoteAuthGCP, got.ProxyConfig[domain.RemoteAuthKey])
	assert.False(t, got.Online)
	assert.Equal(t, "after", got.Description)
}

// The policy is read on every call, so a change after startup applies at once.
func TestRepositoryService_RemoteAuth_PolicyReadPerCall(t *testing.T) {
	policy := cloudauth.Policy{}
	repos := testutil.NewRepoRepo()
	svc := newRepoSvcFull(repos, testutil.NewBlobStoreRepo(), testutil.NewCleanupPolicyRepo()).
		WithCloudAuth(func() cloudauth.Policy { return policy })

	require.ErrorIs(t, svc.Create(context.Background(), gcpProxy("gar-proxy", garURL)), service.ErrInvalidInput)

	policy = gcpEnabled
	require.NoError(t, svc.Create(context.Background(), gcpProxy("gar-proxy", garURL)))
}
