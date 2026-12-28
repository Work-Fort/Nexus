package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A corrupt stored record answers 500; nothing is silently dropped from it.
func TestCorruptIsolatedRecordFailsClosed(t *testing.T) {
	t.Parallel()
	b := domain.IsolatedBinding{MemberJobID: "x", Isolation: domain.IsolationReq{Profile: 1}}
	for name, a := range map[string]domain.StoredIsolatedAttempt{
		"evidence not json": {IsolationEvidence: `nope`},
		"evidence unknown":  {IsolationEvidence: `[{"r":1}]`},
		"receipt unknown":   {SinkReceipt: `{"r":1}`},
		"receipt not json":  {SinkReceipt: `{`},
	} {
		a.Binding, a.Status = b, domain.IsolatedAdmitted
		for _, others := range []bool{false, true} {
			rw := httptest.NewRecorder()
			var ok bool
			if others {
				_, _, ok = attemptsToWire(rw, nil, []domain.StoredIsolatedAttempt{a})
			} else {
				_, _, ok = attemptsToWire(rw, &a, nil)
			}
			if ok || rw.Code != http.StatusInternalServerError {
				t.Errorf("%s: ok %v, status %d", name, ok, rw.Code)
			}
		}
	}
}
