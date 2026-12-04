package group

// A member that could not authenticate to its upstream — nothing was sent, so
// there is no upstream status to report — is a miss like any member whose
// upstream failed (#848): the group asks the next member. When nothing serves
// the path and that member was the first to fail, the group relays the
// member's own opaque answer: the generic report would say its upstream
// answered 502, and the upstream was asked nothing (R20).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/formats"
	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
	"github.com/nexspence-oss/nexspence/internal/testutil"
)

// authFailureBody is the opaque answer of a member that could not
// authenticate.
const authFailureBody = `{"error":"upstream authentication failed"}`

// scriptedMember answers for the members of a group by name:
//   - "auth…": could not authenticate (the marked opaque 502);
//   - "miss-503": its upstream answered 503 (#848's miss);
//   - "absent": a plain 404;
//   - "denied": the member's own refusal, a 403;
//   - "silent": never answers;
//   - anything else serves a body.
type scriptedMember struct{}

func (scriptedMember) Name() string { return "raw" }

func (scriptedMember) ServeHTTP(c *gin.Context) {
	name := c.Param("repoName")
	switch {
	case strings.HasPrefix(name, "auth"):
		repoproxy.RespondUpstreamAuthFailed(c)
	case name == "miss-503":
		c.Set(formats.UpstreamFailureKey, http.StatusServiceUnavailable)
		c.Status(http.StatusNotFound)
	case name == "absent":
		c.Status(http.StatusNotFound)
	case name == "denied":
		c.JSON(http.StatusForbidden, gin.H{"error": "blocked by policy"})
	case name == "silent":
		<-c.Request.Context().Done()
	default:
		c.Data(http.StatusOK, "text/plain", []byte("SERVED by "+name))
	}
}

func scriptedGroup(t *testing.T, members ...string) *gin.Engine {
	t.Helper()
	names := make([]any, 0, len(members))
	repos := make([]*domain.Repository, 0, len(members)+1)
	for _, m := range members {
		names = append(names, m)
		repos = append(repos, &domain.Repository{ID: m, Name: m, Format: "raw", Type: domain.TypeProxy, Online: true})
	}
	repos = append(repos, &domain.Repository{
		ID: "grp-grp", Name: "grp", Format: "raw", Type: domain.TypeGroup, Online: true,
		FormatConfig: map[string]any{"member_names": names},
	})
	d := formats.Deps{Repos: testutil.NewRepoRepo(repos...), RoutingRules: testutil.NewRoutingRuleRepo()}
	groupH := New(d, map[string]formats.FormatHandler{"raw": scriptedMember{}})
	r := gin.New()
	r.Any("/repository/:repoName/*path", groupH.ServeHTTP)
	return r
}

func askScriptedGroup(r *gin.Engine, method string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, "/repository/grp/file.txt", nil))
	return w
}

func TestGroup_MemberThatCannotAuthenticateIsSkipped(t *testing.T) {
	w := askScriptedGroup(scriptedGroup(t, "auth", "healthy"), http.MethodGet)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "SERVED by healthy", w.Body.String())
	assert.Equal(t, "healthy", w.Header().Get("X-Nexspence-Source"))
}

// The first failure wins, as with every failure #848 reports.
func TestGroup_AuthFailureFirstToFail(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members []string
	}{
		{"alone", []string{"auth"}},
		{"before an upstream failure", []string{"auth", "miss-503"}},
		{"before a plain miss", []string{"auth", "absent"}},
		{"before another auth failure", []string{"auth", "auth-2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := askScriptedGroup(scriptedGroup(t, tc.members...), http.MethodGet)

			assert.Equal(t, http.StatusBadGateway, w.Code)
			assert.Equal(t, authFailureBody, w.Body.String(), "the member's own answer, byte for byte")
			assert.Equal(t, "auth", w.Header().Get("X-Nexspence-Source"))
		})
	}
}

func TestGroup_AuthFailureAfterAnotherFailure(t *testing.T) {
	t.Run("upstream failure first", func(t *testing.T) {
		w := askScriptedGroup(scriptedGroup(t, "miss-503", "auth"), http.MethodGet)

		assert.Equal(t, http.StatusBadGateway, w.Code)
		assert.Contains(t, w.Body.String(), `member \"miss-503\" could not answer: its upstream answered 503`)
		assert.NotContains(t, w.Body.String(), repoproxy.UpstreamAuthFailedMessage)
	})
	t.Run("silent member first", func(t *testing.T) {
		shortAnswerTimeout(t)
		w := askScriptedGroup(scriptedGroup(t, "silent", "auth"), http.MethodGet)

		assert.Equal(t, http.StatusBadGateway, w.Code)
		assert.Contains(t, w.Body.String(), `member \"silent\" could not answer: it did not answer in time`)
	})
}

// I8: a member's own refusal still decides; it is not an upstream failure.
func TestGroup_OwnRefusalStillCutsBeforeAnAuthFailure(t *testing.T) {
	w := askScriptedGroup(scriptedGroup(t, "denied", "auth"), http.MethodGet)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "denied", w.Header().Get("X-Nexspence-Source"))
}

func TestGroup_AuthFailureHEADHasNoBody(t *testing.T) {
	w := askScriptedGroup(scriptedGroup(t, "auth"), http.MethodHead)

	assert.Equal(t, http.StatusBadGateway, w.Code)
	assert.Zero(t, w.Body.Len())
}
