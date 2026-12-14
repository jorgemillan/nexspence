package group

import (
	"testing"
	"time"
)

// SetMemberAnswerTimeoutForTest lowers how long the group waits for a member
// to answer, for the duration of the test. Lives in a _test.go file of the
// package, so only this package's tests see it.
func SetMemberAnswerTimeoutForTest(t testing.TB, d time.Duration) {
	t.Helper()
	prev := memberAnswerTimeout
	memberAnswerTimeout = d
	t.Cleanup(func() { memberAnswerTimeout = prev })
}
