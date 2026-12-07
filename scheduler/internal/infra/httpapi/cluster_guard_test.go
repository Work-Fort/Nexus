package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
		for _, p := range []string{"POST /v1/cluster/placements", "GET /v1/cluster/placed?head=h", "POST /v1/cluster/placed/x/cancel"} {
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
