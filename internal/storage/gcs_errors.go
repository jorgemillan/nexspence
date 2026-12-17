package storage

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"

	gcs "cloud.google.com/go/storage"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/logger"
)

// Classes of a gcs store failure. A store error reaches whoever triggered the
// operation — an artifact client of any repository on the store included —
// so its text is fixed per class: no config key, no URL, nothing Google
// wrote. The full detail, without secrets, goes to the log.
const (
	gcsKindBucketNotFound     = "bucket_not_found"
	gcsKindAccessDenied       = "access_denied"
	gcsKindCredentials        = "credentials_unavailable"
	gcsKindEndpointNotAllowed = "endpoint_not_allowed"
	gcsKindRequest            = "request_failed"
)

var gcsKindText = map[string]string{
	gcsKindBucketNotFound:     "bucket does not exist",
	gcsKindAccessDenied:       "access denied",
	gcsKindCredentials:        "credentials unavailable or rejected",
	gcsKindEndpointNotAllowed: "destination blocked by the outbound policy",
	gcsKindRequest:            "request failed",
}

// GCSError is a failure of a gcs store's constructor or of one of its
// operations. Error is a fixed text for its class; Unwrap reaches the cause,
// so errors.Is and errors.As keep working on the SDK's errors.
type GCSError struct {
	kind  string
	op    string
	cause error
}

func (e *GCSError) Error() string { return "gcs " + e.op + ": " + gcsKindText[e.kind] }

// Unwrap returns the underlying error.
func (e *GCSError) Unwrap() error { return e.cause }

// Kind names the class: bucket_not_found, access_denied,
// credentials_unavailable, endpoint_not_allowed or request_failed.
func (e *GCSError) Kind() string { return e.kind }

// classifyGCSError turns err from operation op into a *GCSError and logs
// the detail. It classifies by errors.Is/As, never by message text.
func classifyGCSError(op string, err error) error {
	if err == nil {
		return nil
	}
	var already *GCSError
	if errors.As(err, &already) {
		return err
	}
	kind := gcsErrorKind(err)
	logGCSDetail(op, kind, err)
	return &GCSError{kind: kind, op: op, cause: err}
}

func gcsErrorKind(err error) string {
	var apiErr *googleapi.Error
	var tokErr *gcsTokenError
	var retrieveErr *oauth2.RetrieveError
	switch {
	case errors.Is(err, errGCSEndpointNotAllowed):
		return gcsKindEndpointNotAllowed
	case errors.As(err, &tokErr), errors.As(err, &retrieveErr), errors.Is(err, cloudauth.ErrUnavailable):
		return gcsKindCredentials
	case errors.Is(err, gcs.ErrBucketNotExist):
		return gcsKindBucketNotFound
	case errors.As(err, &apiErr):
		switch apiErr.Code {
		case http.StatusUnauthorized:
			return gcsKindCredentials
		case http.StatusForbidden:
			return gcsKindAccessDenied
		}
	}
	return gcsKindRequest
}

var gcsLog atomic.Pointer[zap.SugaredLogger]

// SetLogger installs the logger gcs store failures are reported through. nil
// restores the default, which discards. Called once from server startup,
// like cloudauth.SetLogger.
func SetLogger(l logger.Logger) {
	gcsLog.Store(l)
}

func gcsLogger() logger.Logger {
	if l := gcsLog.Load(); l != nil {
		return l
	}
	return zap.NewNop().Sugar()
}

// gcsLogMessageMax bounds the part of Google's own error message that is
// logged. It can name the service account, which an operator needs to fix
// IAM (spec 50, C13); it never carries the credential.
const gcsLogMessageMax = 200

// logGCSDetail logs what went wrong without anything secret: the HTTP code,
// the reason and the start of an API error's message; for a token failure the
// token endpoint's status and error code, never its body; for a transport
// failure the URL without userinfo or query (a resumable session's upload_id
// is a credential).
func logGCSDetail(op, kind string, err error) {
	fields := []any{"op", op, "class", kind}
	fields = append(fields, gcsSafeDetail(err)...)
	gcsLogger().Warnw("gcs blob store operation failed", fields...)
}

func gcsSafeDetail(err error) []any {
	var out []any
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if u, perr := url.Parse(urlErr.URL); perr == nil {
			u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
			out = append(out, "method", urlErr.Op, "url", u.String())
		}
	}
	var apiErr *googleapi.Error
	var retrieveErr *oauth2.RetrieveError
	var netErr net.Error
	switch {
	case errors.As(err, &apiErr):
		reason := ""
		if len(apiErr.Errors) > 0 {
			reason = apiErr.Errors[0].Reason
		}
		out = append(out, "status", apiErr.Code, "reason", reason, "message", truncate(apiErr.Message, gcsLogMessageMax))
	case errors.As(err, &retrieveErr):
		status := 0
		if retrieveErr.Response != nil {
			status = retrieveErr.Response.StatusCode
		}
		out = append(out, "token_status", status, "token_error", truncate(retrieveErr.ErrorCode, 64))
	case errors.Is(err, cloudauth.ErrUnavailable):
		out = append(out, "cause", cloudauth.ErrUnavailable.Error())
	case errors.Is(err, gcs.ErrBucketNotExist):
		out = append(out, "cause", gcs.ErrBucketNotExist.Error())
	case errors.Is(err, gcs.ErrObjectNotExist):
		out = append(out, "cause", gcs.ErrObjectNotExist.Error())
	case errors.Is(err, errGCSEndpointNotAllowed):
		out = append(out, "cause", errGCSEndpointNotAllowed.Error())
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		out = append(out, "cause", "context: "+contextCause(err))
	case errors.As(err, &netErr):
		out = append(out, "cause", fmt.Sprintf("network error (%T, timeout=%t)", netErr, netErr.Timeout()))
	default:
		out = append(out, "cause", fmt.Sprintf("%T", innermost(err)))
	}
	return out
}

func contextCause(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline exceeded"
	}
	return "canceled"
}

func innermost(err error) error {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err
		}
		err = next
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return strings.ToValidUTF8(s, "")
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
