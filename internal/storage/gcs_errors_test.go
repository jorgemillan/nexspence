package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	gcs "cloud.google.com/go/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
)

// What no error text may carry: the credential, its key id, the token, the
// service account (C25: not towards artifact clients), the token endpoint's
// body, URLs with a query (a resumable upload_id is a credential) or
// userinfo, and config key names.
var gcsLeaks = []string{
	"T50-SECRET-MARK", "t52-tok-", "t52-detail-", "BEGIN PRIVATE KEY", "private_key_id",
	gcsTestSAMail, "upload_id", "u:p@", "credentials_json", "endpoint", "allowed_hosts", "googleapi:",
}

func assertNoLeak(t *testing.T, msg string) {
	t.Helper()
	for _, s := range gcsLeaks {
		assert.NotContains(t, msg, s)
	}
}

// CA8, CA37 (unit), R6, R25: every failure becomes one of a few fixed texts,
// and the cause stays reachable for errors.Is and errors.As.
func TestClassifyGCSError_Table(t *testing.T) {
	denied := &googleapi.Error{Code: http.StatusForbidden,
		Message: gcsTestSAMail + " does not have storage.objects.create access T50-SECRET-MARK",
		Body:    `{"error":{"message":"T50-SECRET-MARK"}}`,
		Errors:  []googleapi.ErrorItem{{Reason: "forbidden", Message: "T50-SECRET-MARK"}}}
	unauth := &googleapi.Error{Code: http.StatusUnauthorized, Message: "Invalid Credentials T50-SECRET-MARK"}
	throttled := &googleapi.Error{Code: http.StatusTooManyRequests, Body: "<html>upload_id=T50-SECRET-MARK</html>"}
	retrieve := &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest},
		Body: []byte(`{"error":"invalid_grant","error_description":"` + gcsTestSAMail + ` t52-detail-1 T50-SECRET-MARK"}`), ErrorCode: "invalid_grant"}
	resumable := &url.Error{Op: "Post", URL: "https://u:p@storage.googleapis.com/upload/storage/v1/b/b/o?upload_id=T50-SECRET-MARK", Err: io.ErrUnexpectedEOF}

	cases := []struct {
		name string
		err  error
		want string
		is   []error
	}{
		{"bucket missing", fmt.Errorf("storage: bucket doesn't exist: %w", gcs.ErrBucketNotExist), gcsKindBucketNotFound, []error{gcs.ErrBucketNotExist}},
		{"forbidden", denied, gcsKindAccessDenied, nil},
		{"unauthorized", unauth, gcsKindCredentials, nil},
		{"cloudauth unavailable", fmt.Errorf("Get %q: %w", "https://x", cloudauth.ErrUnavailable), gcsKindCredentials, []error{cloudauth.ErrUnavailable}},
		{"token endpoint refused", &url.Error{Op: "Get", URL: "https://storage.googleapis.com/x?upload_id=T50-SECRET-MARK", Err: &gcsTokenError{cause: retrieve}}, gcsKindCredentials, nil},
		{"gate refused", &url.Error{Op: "Post", URL: "https://attacker.example/x?upload_id=T50-SECRET-MARK", Err: errGCSEndpointNotAllowed}, gcsKindEndpointNotAllowed, []error{errGCSEndpointNotAllowed}},
		{"throttled", fmt.Errorf("storage: retry failed after 6 attempts; last error: %w", throttled), gcsKindRequest, nil},
		{"resumable chunk", resumable, gcsKindRequest, []error{io.ErrUnexpectedEOF}},
		{"stream read", fmt.Errorf("read: %w", io.ErrUnexpectedEOF), gcsKindRequest, []error{io.ErrUnexpectedEOF}},
		{"writer close", errors.New("googleapi: got HTTP response code 502 with body: <html>T50-SECRET-MARK</html>"), gcsKindRequest, nil},
		{"canceled", fmt.Errorf("x: %w", context.Canceled), gcsKindRequest, []error{context.Canceled}},
	}
	seen := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyGCSError("put", tc.err)
			var ge *GCSError
			require.True(t, errors.As(got, &ge))
			assert.Equal(t, tc.want, ge.Kind())
			assertNoLeak(t, got.Error())
			assert.True(t, errors.Is(got, tc.err), "the cause stays reachable")
			for _, target := range tc.is {
				assert.True(t, errors.Is(got, target))
			}
			if prev, ok := seen[tc.want]; ok {
				assert.Equal(t, prev, got.Error(), "one fixed text per class")
			}
			seen[tc.want] = got.Error()
		})
	}
	var apiErr *googleapi.Error
	require.True(t, errors.As(classifyGCSError("put", denied), &apiErr))
	assert.Equal(t, http.StatusForbidden, apiErr.Code)

	// R6: the classes the connection test tells apart read differently.
	texts := map[string]bool{}
	for _, k := range []string{gcsKindBucketNotFound, gcsKindAccessDenied, gcsKindCredentials, gcsKindEndpointNotAllowed, gcsKindRequest} {
		texts[(&GCSError{kind: k, op: "probe"}).Error()] = true
	}
	assert.Len(t, texts, 5)

	assert.Nil(t, classifyGCSError("put", nil))
	already := classifyGCSError("put", denied)
	assert.Same(t, already, classifyGCSError("get", already), "a classified error is not wrapped twice")
}

// The log gets the detail an operator needs — class, operation, HTTP code,
// reason, the start of Google's message (which may name the service
// account, C13) — but never the token endpoint's body, a URL query or
// userinfo, or the credential.
func TestLogGCSDetail_NoSecrets(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	SetLogger(zap.New(core).Sugar())
	t.Cleanup(func() { SetLogger(nil) })

	denied := &googleapi.Error{Code: http.StatusForbidden, Message: gcsTestSAMail + " lacks storage.objects.get",
		Errors: []googleapi.ErrorItem{{Reason: "forbidden"}}, Body: "T50-SECRET-MARK"}
	retrieve := &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest},
		Body: []byte("t52-detail-9 T50-SECRET-MARK"), ErrorCode: "invalid_grant"}
	for _, err := range []error{
		denied,
		&url.Error{Op: "Post", URL: "https://u:p@storage.googleapis.com/upload?upload_id=T50-SECRET-MARK", Err: &gcsTokenError{cause: retrieve}},
		&url.Error{Op: "Get", URL: "https://storage.googleapis.com/b/o?upload_id=T50-SECRET-MARK", Err: io.ErrUnexpectedEOF},
		errors.New("googleapi: got HTTP response code 502 with body: T50-SECRET-MARK"),
	} {
		_ = classifyGCSError("get", err)
	}
	entries := logs.All()
	require.Len(t, entries, 4)
	var all strings.Builder
	for _, e := range entries {
		all.WriteString(e.Message)
		for k, v := range e.ContextMap() {
			fmt.Fprintf(&all, " %s=%v", k, v)
		}
		all.WriteString("\n")
	}
	out := all.String()
	for _, s := range []string{"T50-SECRET-MARK", "t52-detail-", "upload_id", "u:p@"} {
		assert.NotContains(t, out, s)
	}
	assert.Contains(t, out, gcsTestSAMail, "the admin log keeps the principal for IAM diagnosis")
	assert.Contains(t, out, "403")
	assert.Contains(t, out, "forbidden")
	assert.Contains(t, out, "invalid_grant")
	assert.Contains(t, out, "storage.googleapis.com/upload")
}
