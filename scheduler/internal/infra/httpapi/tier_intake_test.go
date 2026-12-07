package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// An intake call names its peer by the connection's address alone, through each accept_into
// entry's from: a peer reached through a bridge has a loopback url here (say
// http://127.0.0.1:8377) while its calls come from another loopback address (127.0.0.3), and
// only from decides. An address of accept_workers_from that is in no from, one in two froms,
// and a header naming an address are refused.
func TestIntakeCallsNameThePeerByFrom(t *testing.T) {
	list := func(e ...string) *domain.Allowlist {
		l, err := domain.NewAllowlist(e, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	accept := list("127.0.0.1", "127.0.0.3", "127.0.0.4", "127.0.0.5")
	a := &tierAPI{w: &workerAPI{accept: accept}, intake: IntakeFrom{"laptop": list("127.0.0.3", "127.0.0.5"), "box": list("127.0.0.4", "127.0.0.5")}}
	call := func(remote string, hdr map[string]string) (int, string) {
		got := ""
		h := func(w http.ResponseWriter, r *http.Request) { got = peerOf(r); w.WriteHeader(http.StatusNoContent) }
		r := httptest.NewRequest("POST", "/v1/tier/intakes", nil)
		r.RemoteAddr = remote
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		a.guard(a.peer(h))(rec, r)
		return rec.Code, got
	}
	for _, c := range []struct {
		name, remote string
		hdr          map[string]string
		code         int
		peer         string
	}{
		{"laptop by its from", "127.0.0.3:40000", nil, 204, "laptop"},
		{"box by its from", "127.0.0.4:40000", nil, 204, "box"},
		{"the host of laptop's url is not laptop", "127.0.0.1:40000", nil, 403, ""},
		{"an address in two froms", "127.0.0.5:40000", nil, 403, ""},
		{"a header does not name a peer", "127.0.0.1:40000", map[string]string{"X-Forwarded-For": "127.0.0.3"}, 403, ""},
		{"not even accepted", "127.0.0.9:40000", nil, 403, ""},
	} {
		if code, peer := call(c.remote, c.hdr); code != c.code || peer != c.peer {
			t.Errorf("%s: %d %q, want %d %q", c.name, code, peer, c.code, c.peer)
		}
	}
	// with no accept_into nobody may ask
	none := &tierAPI{w: &workerAPI{accept: accept}, intake: IntakeFrom{}}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/tier/intakes", nil)
	r.RemoteAddr = "127.0.0.3:40000"
	none.guard(none.peer(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))(rec, r)
	if rec.Code != 403 {
		t.Errorf("no accept_into: %d", rec.Code)
	}
}
