package e2e

import (
	"strings"
	"testing"
	"time"
)

func ownedDoc(owner, id string) string {
	return strings.Replace(jobDoc(id, ram16, 0), `"owner":"e2e"`, `"owner":"`+owner+`"`, 1)
}

// A reservation made and cancelled over the command line and the REST API: another owner's
// job waits while it is in force and runs once it is cancelled; the refusals have clear text.
func TestReservationOverCLIAndREST(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if out, code := d.CLI("reserve"); code != 0 || !strings.Contains(out, "no reservation") {
		t.Fatalf("reserve with none: %d %s", code, out)
	}
	out, code := d.CLI("reserve", "--owner", "alice", "--minutes", "30", "--grace", "2", "--note", "smoke test")
	if code != 0 || !strings.Contains(out, "main lane reserved for alice") || !strings.Contains(out, "smoke test") {
		t.Fatalf("reserve: %d %s", code, out)
	}
	if out, code := d.CLI("reserve"); code != 0 || !strings.Contains(out, "reserved for alice") {
		t.Errorf("show: %d %s", code, out)
	}
	if out, code := d.CLI("reserve", "--owner", "bob", "--minutes", "5"); code == 0 || !strings.Contains(out, "already reserved") || !strings.Contains(out, "alice") {
		t.Errorf("a second reservation: %d %s", code, out)
	}
	if out, code := d.CLI("reserve", "--owner", "bob", "--minutes", "0"); code == 0 || !strings.Contains(out, "minutes must be") {
		t.Errorf("minutes out of range: %d %s", code, out)
	}
	if out, code := d.CLI("reserve", "--owner", "bob", "--minutes", "5", "--hours", "2"); code == 0 || !strings.Contains(out, "unknown flag") {
		t.Errorf("unknown flag: %d %s", code, out)
	}

	code, got := d.API("GET", "/v1/queue/reservation", "")
	r, _ := got["reservation"].(map[string]any)
	if code != 200 || r["owner"] != "alice" || r["note"] != "smoke test" || r["grace_minutes"] != 2.0 || r["first_job_started"] != false || r["hold_background"] != false || r["ends_at"] == nil || r["created"] == nil {
		t.Fatalf("GET reservation: %d %v", code, got)
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["reservation"] == nil {
		t.Errorf("the queue state has no reservation: %v", q)
	}

	// bob's job waits while the lane is reserved for alice
	if code, out := d.API("POST", "/v1/jobs", ownedDoc("bob", "bob1")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, job := d.API("GET", "/v1/jobs/bob1", ""); job["state"] != "pending" {
		t.Fatalf("bob's job is %v while the lane is reserved for alice", job["state"])
	}
	if out, code := d.CLI("reserve", "--cancel"); code != 0 || !strings.Contains(out, "cancelled") {
		t.Fatalf("cancel: %d %s", code, out)
	}
	if job := d.WaitJob("bob1", "done", "failed"); job["state"] != "done" {
		t.Errorf("bob's job: %v", job["state"])
	}
	if code, _ := d.API("DELETE", "/v1/queue/reservation", ""); code != 404 {
		t.Errorf("cancel with none: %d", code)
	}
	if n := titles(t, d); n["nexus reservation for alice created"] != 1 || n["nexus reservation for alice ended: cancelled"] != 1 {
		t.Errorf("posts: %v", n)
	}

	// REST: a body with an unknown field or a bad value is refused; a good one is made and cancelled
	for _, body := range []string{`{"owner":"alice","minutes":5,"hours":1}`, `{"owner":"","minutes":5}`, `{"owner":"alice","minutes":5000}`, `{"owner":"alice","minutes":5,"grace_minutes":500}`} {
		if code, out := d.API("POST", "/v1/queue/reservation", body); code != 422 {
			t.Errorf("POST %s: %d %v", body, code, out)
		}
	}
	code, got = d.API("POST", "/v1/queue/reservation", `{"owner":"alice","minutes":5,"hold_background":true}`)
	r, _ = got["reservation"].(map[string]any)
	if code != 200 || r["owner"] != "alice" || r["hold_background"] != true || r["grace_minutes"] != 5.0 {
		t.Fatalf("POST reservation: %d %v", code, got)
	}
	if code, _ := d.API("POST", "/v1/queue/reservation", `{"owner":"bob","minutes":5}`); code != 409 {
		t.Errorf("a second reservation: %d", code)
	}
	code, got = d.API("DELETE", "/v1/queue/reservation", "")
	if ended, _ := got["ended"].(map[string]any); code != 200 || ended["owner"] != "alice" {
		t.Errorf("DELETE reservation: %d %v", code, got)
	}
	if _, got := d.API("GET", "/v1/queue/reservation", ""); got["reservation"] != nil {
		t.Errorf("a reservation is left: %v", got)
	}
}

// The same over MCP, and a reservation survives a restart of the daemon.
func TestReservationOverMCPAndRestart(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	m := d.StartMCP()
	if _, text, bad := m.Tool("queue_reserve", map[string]any{"owner": "alice", "minutes": 0}); !bad || !strings.Contains(text, "minutes must be") {
		t.Errorf("queue_reserve with no minutes: %v %s", bad, text)
	}
	if _, text, bad := m.Tool("queue_reserve", map[string]any{"owner": "alice", "minutes": 20, "hold_background": true, "note": "batch"}); bad {
		t.Fatalf("queue_reserve: %s", text)
	}
	if _, text, bad := m.Tool("queue_reserve", map[string]any{"owner": "bob", "minutes": 20}); !bad || !strings.Contains(text, "alice") {
		t.Errorf("second queue_reserve: %v %s", bad, text)
	}
	q, _, _ := m.Tool("queue_status", nil)
	if r, _ := q["reservation"].(map[string]any); r["owner"] != "alice" {
		t.Errorf("queue_status: %v", q)
	}
	d.Stop()
	d.Start()
	_, got := d.API("GET", "/v1/queue/reservation", "")
	if r, _ := got["reservation"].(map[string]any); r["owner"] != "alice" || r["note"] != "batch" || r["hold_background"] != true {
		t.Fatalf("after a restart: %v", got)
	}
	m = d.StartMCP()
	if out, text, bad := m.Tool("queue_unreserve", nil); bad || out["ended"] == nil {
		t.Errorf("queue_unreserve: %v %s", bad, text)
	}
	if _, text, bad := m.Tool("queue_unreserve", nil); !bad || !strings.Contains(text, "no reservation") {
		t.Errorf("queue_unreserve with none: %v %s", bad, text)
	}
}
