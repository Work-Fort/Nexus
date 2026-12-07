package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A lease call is answered only to an address of the list: the connection's address counts,
// not a header; an IPv4 address in its IPv6 form is the IPv4 one; with an empty list the
// machine takes no worker.
func TestWorkerCallsAreGuardedByAddress(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	call := func(accept []string, remote string, hdr map[string]string) int {
		al, err := domain.NewAllowlist(accept, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		w := &workerAPI{accept: al}
		r := httptest.NewRequest("GET", "/v1/worker/leases/x", nil)
		r.RemoteAddr = remote
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		w.guard(ok)(rec, r)
		return rec.Code
	}
	list := []string{"100.64.0.1", "10.0.0.1", "127.0.0.1"}
	cases := []struct {
		name   string
		accept []string
		remote string
		hdr    map[string]string
		want   int
	}{
		{"the control address", list, "100.64.0.1:5555", nil, 204},
		{"the link address", list, "10.0.0.1:5555", nil, 204},
		{"loopback", list, "127.0.0.1:5555", nil, 204},
		{"another address", list, "100.64.0.9:5555", nil, 403},
		{"a header does not make an address", list, "100.64.0.9:5555", map[string]string{"X-Forwarded-For": "10.0.0.1", "X-Real-Ip": "10.0.0.1"}, 403},
		{"an IPv4 address as IPv6", list, "[::ffff:10.0.0.1]:5555", nil, 204},
		{"an address that is not one", list, "nonsense", nil, 403},
		{"an empty list takes no worker", nil, "127.0.0.1:5555", nil, 403},
	}
	for _, c := range cases {
		if got := call(c.accept, c.remote, c.hdr); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
