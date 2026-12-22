// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/notify"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/webhooks"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// verifiedEvents is a webhook receiver that verifies every delivery's signature with the
// Standard Webhooks library and keeps the verified envelopes.
type verifiedEvents struct {
	mu     sync.Mutex
	secret string
	events []map[string]any
	bad    []string
}

func (v *verifiedEvents) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	v.mu.Lock()
	defer v.mu.Unlock()
	wh, err := standardwebhooks.NewWebhook(v.secret)
	if err == nil {
		err = wh.Verify(body, r.Header)
	}
	if err != nil {
		v.bad = append(v.bad, err.Error())
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var env map[string]any
	_ = json.Unmarshal(body, &env)
	env["webhook-id"] = r.Header.Get("webhook-id")
	env["raw"] = body
	v.events = append(v.events, env)
	w.WriteHeader(http.StatusNoContent)
}

func (v *verifiedEvents) types() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for _, e := range v.events {
		out = append(out, e["type"].(string))
	}
	return out
}

func (v *verifiedEvents) snapshot() ([]map[string]any, []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]map[string]any{}, v.events...), append([]string{}, v.bad...)
}

// The full round trip: an admin subscribes a receiver over the API, a job is submitted and
// runs, and the receiver verifies and gets submitted, started, step_finished and finished,
// in that order, with the job's labels and links. A job without the label sends nothing.
func TestWebhookRoundTripThroughAJob(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "machine")
	if err := os.MkdirAll(fake, 0o700); err != nil {
		t.Fatal(err)
	}
	port := testkit.FreePort(t)
	baseline, sha := testkit.Baseline(t)
	cmd, _ := json.Marshal([]string{"python3", "-I", testkit.MockServer(), "--port", "{port}", "--slots", "{slots}", "--n-ctx", "{n_ctx}", "--gufo"})
	for name, text := range map[string]string{"gufo.container": baseline, "port": fmt.Sprint(port),
		"images": "ghcr.io/gufo-org/toolboxes/gufo-runtime:0.35.0\n", "mock_cmd.json": string(cmd)} {
		if err := os.WriteFile(filepath.Join(fake, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := sqlite.Open(filepath.Join(dir, "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(fake)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mach.Close(); _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hooks := webhooks.New(store.DB(), store, nil, log)
	cfg := service.Config{Policy: testkit.Policy(port), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: filepath.Join(dir, "results"), HealthTimeout: 6 * time.Second, HealthPoll: 50 * time.Millisecond,
		GuardPoll: 100 * time.Millisecond, IdlePoll: 50 * time.Millisecond, GuardMaxReadFailures: 3, MaxResumes: 2,
		PublicURL: "https://nexus.example"}
	svc, runner := service.New(cfg, service.Deps{Store: store, Machine: mach, Server: gufo.New(cfg.Policy.ServerBaseURL, "/health"),
		Steps: steprun.Runner{}, Spans: results.Reader{}, Log: log, Notifier: notify.Discard{}, Events: hooks, Webhooks: hooks})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	httpapi.RegisterAdminWebhooks(mux, svc)
	srv := httptest.NewServer(httpapi.WithMiddleware(mux, log))
	t.Cleanup(srv.Close)

	rcv := &verifiedEvents{}
	rsrv := httptest.NewServer(rcv)
	t.Cleanup(rsrv.Close)

	// subscribe: the secret is in the create answer only
	code, out := call(t, srv, "POST", "/v1/admin/webhooks", fmt.Sprintf(`{"url":%q,"label_filter":["flow/item=wi_1"]}`, rsrv.URL))
	secret, _ := out["secret"].(string)
	id, _ := out["id"].(string)
	if code != 201 || !strings.HasPrefix(secret, "whsec_") || id == "" {
		t.Fatalf("create: %d %v", code, out)
	}
	rcv.mu.Lock()
	rcv.secret = secret
	rcv.mu.Unlock()
	for _, path := range []string{"/v1/admin/webhooks", "/v1/admin/webhooks/" + id} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || strings.Contains(string(b), secret) || strings.Contains(string(b), `"secret"`) {
			t.Errorf("GET %s leaks the secret or failed: %d %s", path, resp.StatusCode, b)
		}
	}
	if code, out := call(t, srv, "POST", "/v1/admin/webhooks", `{"url":"ftp://nowhere"}`); code != 422 {
		t.Errorf("a bad url: %d %v", code, out)
	}
	if code, _ := call(t, srv, "GET", "/v1/admin/webhooks/wh_nobody", ""); code != 404 {
		t.Errorf("an unknown subscription: %d", code)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone, hooksDone := make(chan struct{}), make(chan struct{})
	go func() { runner.Run(ctx); close(runDone) }()
	go func() { hooks.Run(ctx, 50*time.Millisecond); close(hooksDone) }()
	t.Cleanup(func() {
		cancel()
		for _, ch := range []chan struct{}{runDone, hooksDone} {
			select {
			case <-ch:
			case <-time.After(30 * time.Second):
				t.Error("the runner or the dispatcher did not stop")
			}
		}
	})

	jobDoc := func(id, labels string) string {
		return fmt.Sprintf(`{"id":%q,"owner":"tester","lane":"background","labels":%s,"steps":[{"tool":"fetch","args":["exp1","--ignore-server"]}]}`, id, labels)
	}
	if code, out := call(t, srv, "POST", "/v1/jobs", jobDoc("other", `{"flow/item":"wi_2"}`)); code != 201 {
		t.Fatalf("submit other: %d %v", code, out)
	}
	code, out = call(t, srv, "POST", "/v1/jobs", jobDoc("hooked", `{"flow/item":"wi_1","team":"nexus"}`))
	if code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}

	want := []string{domain.EventJobSubmitted, domain.EventJobStarted, domain.EventJobStepFinished, domain.EventJobFinished}
	deadline := time.Now().Add(40 * time.Second)
	for len(rcv.types()) < len(want) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	events, bad := rcv.snapshot()
	if len(bad) > 0 {
		t.Fatalf("deliveries that did not verify: %v", bad)
	}
	if got := rcv.types(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("event types %v, want %v", got, want)
	}
	for i, ev := range events {
		data, _ := ev["data"].(map[string]any)
		labels, _ := data["labels"].(map[string]any)
		links, _ := data["links"].(map[string]any)
		if data["job_id"] != "hooked" || data["owner"] != "tester" || labels["team"] != "nexus" || data["at"] == nil ||
			links["api"] != "https://nexus.example/v1/jobs/hooked" || links["web"] != "https://nexus.example/#/job/hooked" {
			t.Errorf("event %d data: %v", i, data)
		}
		if ev["webhook-id"] != domain.WebhookEventID(id, int64(i+1)) {
			t.Errorf("event %d id %v", i, ev["webhook-id"])
		}
	}
	var step nexusv1.JobStepFinished
	if typ, _, err := wire.UnmarshalStandardWebhook(events[2]["raw"].([]byte), &step); err != nil || typ != domain.EventJobStepFinished ||
		step.GetStepIndex() != 0 || step.GetTool() != "fetch" || step.ExitCode == nil || step.GetExitCode() != 0 || step.GetOutcome() != domain.OutcomeOK ||
		step.GetMeta().GetSource() != "nexus" || step.GetMeta().GetSubject() != "hooked" {
		t.Errorf("step_finished data: %s %v %v", typ, &step, err)
	}
	var fin nexusv1.JobFinished
	if typ, _, err := wire.UnmarshalStandardWebhook(events[3]["raw"].([]byte), &fin); err != nil || typ != domain.EventJobFinished ||
		fin.GetState() != "done" || fin.GetError() != "" || fin.GetLinks().GetApi() != "https://nexus.example/v1/jobs/hooked" {
		t.Errorf("finished data: %s %v %v", typ, &fin, err)
	}

	// the labels come back in GET and the list, and select jobs there
	code, out = call(t, srv, "GET", "/v1/jobs/hooked", "")
	if spec, _ := out["spec"].(map[string]any); code != 200 || spec["labels"].(map[string]any)["team"] != "nexus" {
		t.Errorf("get: %d %v", code, out["spec"])
	}
	code, out = call(t, srv, "GET", "/v1/jobs?label=flow/item=wi_1&label=team", "")
	jobs, _ := out["jobs"].([]any)
	if code != 200 || len(jobs) != 1 || jobs[0].(map[string]any)["id"] != "hooked" || jobs[0].(map[string]any)["labels"].(map[string]any)["team"] != "nexus" {
		t.Errorf("label filter: %d %v", code, out)
	}
	if code, out := call(t, srv, "GET", "/v1/jobs?label=flow/item", ""); code != 200 || out["total"] != 2.0 {
		t.Errorf("key-only label filter: %d %v", code, out)
	}
	if code, _ := call(t, srv, "GET", "/v1/jobs?label=bad%20key", ""); code != 422 {
		t.Errorf("a bad label selector: %d", code)
	}

	// the receiver answers before the dispatcher records the attempt, so wait
	// for the record of each delivery the receiver has seen
	waitDeliveries := func(n int) {
		t.Helper()
		for time.Now().Before(deadline) {
			if code, out := call(t, srv, "GET", "/v1/admin/webhooks/"+id+"/deliveries", ""); code == 200 {
				if ds, _ := out["deliveries"].([]any); len(ds) >= n {
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("fewer than %d deliveries recorded by the deadline", n)
	}
	waitDeliveries(len(want))

	// the attempts are listed; a replay after the second event sends the last two again
	code, out = call(t, srv, "GET", "/v1/admin/webhooks/"+id+"/deliveries", "")
	if ds, _ := out["deliveries"].([]any); code != 200 || len(ds) != 4 || ds[0].(map[string]any)["status_code"] != 204.0 {
		t.Errorf("deliveries: %d %v", code, out)
	}
	var deliveries struct {
		Deliveries []json.RawMessage `json:"deliveries"`
	}
	_, raw := get(t, srv, "/v1/admin/webhooks/"+id+"/deliveries")
	if err := json.Unmarshal([]byte(raw), &deliveries); err != nil || len(deliveries.Deliveries) != 4 {
		t.Fatalf("deliveries: %s %v", raw, err)
	}
	for _, b := range deliveries.Deliveries {
		var d nexusv1.WebhookDelivery
		if err := wire.Unmarshal(b, &d); err != nil || d.GetStatusCode() != 204 || d.GetAttemptedAt() == nil || !strings.HasPrefix(d.GetWebhookId(), "msg_") || d.GetType() == "" {
			t.Errorf("delivery %s: %v %v", b, &d, err)
		}
	}
	var sub nexusv1.WebhookSubscription
	if _, raw := get(t, srv, "/v1/admin/webhooks/"+id); wire.Unmarshal([]byte(raw), &sub) != nil || sub.GetId() != id || sub.GetUrl() != rsrv.URL ||
		len(sub.GetLabelFilter()) != 1 || sub.GetLabelFilter()[0].GetKey() != "flow/item" || sub.GetLabelFilter()[0].GetValue() != "wi_1" ||
		!sub.GetLabelFilter()[0].GetHasValue() || sub.GetCreatedAt() == nil {
		t.Errorf("subscription: %s %v", raw, &sub)
	}
	code, out = call(t, srv, "POST", "/v1/admin/webhooks/"+id+"/replay?after="+domain.WebhookEventID(id, 2), "")
	if code != 202 || out["queued"] != 2.0 {
		t.Fatalf("replay: %d %v", code, out)
	}
	for len(rcv.types()) < 6 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := rcv.types(); len(got) != 6 || got[4] != domain.EventJobStepFinished || got[5] != domain.EventJobFinished {
		t.Errorf("after the replay: %v", got)
	}
	waitDeliveries(6)
	if code, _ := call(t, srv, "DELETE", "/v1/admin/webhooks/"+id, ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
}
