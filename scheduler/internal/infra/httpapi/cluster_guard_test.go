package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The cluster calls are answered only to an address of peers.accept_workers_from, as leases are.
func TestClusterCallsAreGuardedByAddress(t *testing.T) {
	for _, c := range []struct {
		accept []string
		want   string
	}{{[]string{"10.0.0.1"}, "this address may not place jobs here"}, {nil, "this machine takes no placement"}} {
		al, err := domain.NewAllowlist(c.accept, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		RegisterCluster(mux, nil, al)
		for _, p := range []string{"POST /v1/cluster/placements", "GET /v1/cluster/placed?head=h", "POST /v1/cluster/placed/x/cancel",
			"POST /v1/cluster/placements/v2/isolated", "POST /v1/cluster/placements/v2/isolated/resolve-or-fence", "POST /v1/cluster/placements/v2/isolated/cancel",
			"GET /v1/cluster/placements/v2/isolated/capabilities"} {
			method, path, _ := strings.Cut(p, " ")
			r := httptest.NewRequest(method, path, strings.NewReader("{}"))
			r.RemoteAddr = "10.0.0.9:5555"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, r)
			if rec.Code != 403 || !strings.Contains(rec.Body.String(), c.want) {
				t.Errorf("%s with %v: %d %s", p, c.accept, rec.Code, rec.Body.String())
			}
		}
	}
}

// The v2 isolated routes decode with DiscardUnknown false: an unknown field is refused 400 before
// anything reaches the service, and no verified TLS client certificate means no peer identity.
func TestIsolatedRoutesRefuseUnknownFields(t *testing.T) {
	al, err := domain.NewAllowlist([]string{"10.0.0.9"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterCluster(mux, nil, al)
	for _, p := range []string{"/v1/cluster/placements/v2/isolated", "/v1/cluster/placements/v2/isolated/resolve-or-fence", "/v1/cluster/placements/v2/isolated/cancel"} {
		r := httptest.NewRequest("POST", p, strings.NewReader(`{"binding":{"head":"h"},"surprise":1}`))
		r.RemoteAddr = "10.0.0.9:5555"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != 400 {
			t.Errorf("%s with an unknown field: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	if got := authenticatedPeer(httptest.NewRequest("POST", "/", nil)); got != "" {
		t.Errorf("peer without TLS = %q, want empty", got)
	}
}

// Defined-enum check after strict decoding: protojson accepts "profile": 99, the routes do not;
// an UNSPECIFIED or missing binding profile is refused too.
func TestIsolatedRoutesRefuseUnknownEnumNumbers(t *testing.T) {
	al, err := domain.NewAllowlist([]string{"10.0.0.9"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterCluster(mux, nil, al)
	bodies := []string{
		`{"binding":{"head":"h","isolation":{"profile":99}}}`,
		`{"binding":{"head":"h","isolation":{"profile":0}}}`,
		`{"binding":{"head":"h","isolation":{"profile":"ISOLATION_PROFILE_UNSPECIFIED"}}}`,
		`{"binding":{"head":"h"}}`,
		`{}`,
	}
	for _, p := range []string{"/v1/cluster/placements/v2/isolated", "/v1/cluster/placements/v2/isolated/resolve-or-fence", "/v1/cluster/placements/v2/isolated/cancel"} {
		for _, b := range bodies {
			r := httptest.NewRequest("POST", p, strings.NewReader(b))
			r.RemoteAddr = "10.0.0.9:5555"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, r)
			if rec.Code != 400 {
				t.Errorf("%s %s: %d %s", p, b, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestCheckKnownEnumsNested(t *testing.T) {
	ok := &nexusv1.ResolveOrFenceIsolatedAttemptResponse{Outcome: nexusv1.ResolveIsolatedOutcome_RESOLVE_ISOLATED_OUTCOME_MISMATCH,
		OtherAttempts: []*nexusv1.StoredIsolatedAttempt{{Status: nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_ADMITTED}}}
	if err := checkKnownEnums(ok.ProtoReflect()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*nexusv1.ResolveOrFenceIsolatedAttemptResponse{
		{Outcome: 99},
		{OtherAttempts: []*nexusv1.StoredIsolatedAttempt{{Status: 99}}},
		{Attempt: &nexusv1.StoredIsolatedAttempt{CleanupStatus: 99}},
		{Attempt: &nexusv1.StoredIsolatedAttempt{Binding: &nexusv1.IsolatedPlacementBinding{Isolation: &nexusv1.IsolationRequirement{Profile: 99}}}},
		{Attempt: &nexusv1.StoredIsolatedAttempt{IsolationEvidence: []*nexusv1.IsolationEvidence{{ChannelMode: 99}}}},
	} {
		if checkKnownEnums(bad.ProtoReflect()) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}
