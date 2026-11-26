package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"nexus/internal/domain"
	"nexus/internal/testkit"
)

// workerPolicy is the test policy with a head engine that has a worker and a worker engine.
func workerPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	head := testkit.Engine()
	head.Name, head.Unit = "llama-rpc", "nexus-llama-rpc"
	head.Worker = &domain.WorkerLink{Peer: "periph", Engine: "rpc-worker", Port: 50052}
	worker := testkit.Engine()
	worker.Name, worker.Unit, worker.Role, worker.HealthPath = "rpc-worker", "nexus-rpc-worker", domain.EngineRoleWorker, ""
	worker.AllowedFlags = []string{"--threads"}
	worker.FlagRanges, worker.ModelFlags = nil, nil
	p.Engines["llama-rpc"], p.Engines["rpc-worker"] = head, worker
	return p
}

func TestWorkerBlockInAServerBlock(t *testing.T) {
	p := workerPolicy()
	job := func(server string) []byte {
		return []byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}],"server":` + server + `}`)
	}
	cases := []struct {
		name, server, want string
	}{
		{"a worker with a tag and flags", `{"engine":"llama-rpc","image_tag":"t1","worker":{"image_tag":"w1","flags":{"--threads":"4"}}}`, ""},
		{"a worker with a tag only", `{"engine":"llama-rpc","image_tag":"t1","worker":{"image_tag":"w1"}}`, ""},
		{"the worker is required", `{"engine":"llama-rpc","image_tag":"t1"}`, "server.worker: required"},
		{"a worker needs a tag", `{"engine":"llama-rpc","image_tag":"t1","worker":{}}`, "server.worker.image_tag: required"},
		{"a worker flag may not be --rpc", `{"engine":"llama-rpc","image_tag":"t1","worker":{"image_tag":"w","flags":{"--rpc":"x:1"}}}`, "server.worker.flags: --rpc may not be set"},
		{"a worker flag may not be --host", `{"engine":"llama-rpc","image_tag":"t1","worker":{"image_tag":"w","flags":{"--host":"x"}}}`, "may not be set"},
		{"an unknown key", `{"engine":"llama-rpc","image_tag":"t1","worker":{"image_tag":"w","env":{}}}`, "unknown key"},
		{"an engine without a worker part", `{"engine":"llama-server","image_tag":"t1","worker":{"image_tag":"w"}}`, "has no worker part"},
		{"a worker engine is not for a job", `{"engine":"rpc-worker","image_tag":"t1"}`, "only a peer's lease starts it"},
	}
	for _, c := range cases {
		_, err := domain.ParseJob(job(c.server), p)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
}

func TestWorkerRoundTripAndKey(t *testing.T) {
	p := workerPolicy()
	spec, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}],"server":{"engine":"llama-rpc","image_tag":"t1","worker":{"image_tag":"w1","flags":{"--threads":4}}}}`), p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(spec)
	var back domain.JobSpec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Server.Worker == nil || back.Server.Worker.ImageTag != "w1" || back.Server.Worker.Flags["--threads"].Value != "4" {
		t.Fatalf("round trip: %+v", back.Server.Worker)
	}
	if back.Server.Key() != spec.Server.Key() {
		t.Fatal("the key changed")
	}
	other := spec.Server
	other.Worker = &domain.WorkerSpec{ImageTag: "w2"}
	if other.Key() == spec.Server.Key() {
		t.Fatal("the worker is part of the server's identity")
	}
}

func TestLeaseJob(t *testing.T) {
	p := workerPolicy()
	lease := func(extra string) []byte {
		return []byte(`{"owner":"lease-head","steps":[],"server":{"engine":"rpc-worker","image_tag":"w1","flags":{"--threads":"2"}},"lease":{"holder":"head/j1","ttl_s":60}` + extra + `}`)
	}
	spec, err := domain.ParseJob(lease(""), p)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Lease == nil || spec.Lease.Holder != "head/j1" || spec.Lease.TTLS != 60 || len(spec.Steps) != 0 {
		t.Fatalf("%+v", spec.Lease)
	}
	bad := []struct{ name, doc, want string }{
		{"a lease with a step", `{"owner":"o","steps":[{"tool":"fake","args":["x"]}],"server":{"engine":"rpc-worker","image_tag":"w"},"lease":{"holder":"a/b"}}`, "a lease has none"},
		{"a lease on the baseline", `{"owner":"o","steps":[],"lease":{"holder":"a/b"}}`, "must name a worker engine"},
		{"a lease on an ordinary engine", `{"owner":"o","steps":[],"server":{"engine":"llama-server","image_tag":"t"},"lease":{"holder":"a/b"}}`, "must name a worker engine"},
		{"a bad holder", `{"owner":"o","steps":[],"server":{"engine":"rpc-worker","image_tag":"w"},"lease":{"holder":"nope"}}`, "lease.holder"},
		{"a ttl too short", `{"owner":"o","steps":[],"server":{"engine":"rpc-worker","image_tag":"w"},"lease":{"holder":"a/b","ttl_s":1}}`, "lease.ttl_s"},
		{"a flag the worker does not allow", `{"owner":"o","steps":[],"server":{"engine":"rpc-worker","image_tag":"w","flags":{"--ctx-size":"1"}},"lease":{"holder":"a/b"}}`, "not an allowed flag"},
		{"no holder", `{"owner":"o","steps":[],"server":{"engine":"rpc-worker","image_tag":"w"},"lease":{}}`, "lease.holder: required"},
	}
	for _, c := range bad {
		if _, err := domain.ParseJob([]byte(c.doc), p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
	if _, err := domain.ParseJob([]byte(`{"owner":"o","steps":[]}`), p); err == nil {
		t.Error("a job without steps and without a lease is refused")
	}
}

func TestWorkerSettingsValidate(t *testing.T) {
	p := workerPolicy()
	w := p.Engine("rpc-worker")
	if err := w.Validate(); err != nil {
		t.Fatalf("a worker with no health path: %v", err)
	}
	if w.WorkerPort() != w.ContainerPort {
		t.Fatal("the health port defaults to the container port")
	}
	w.HealthPort = 7
	if w.WorkerPort() != 7 {
		t.Fatal("health_port wins")
	}
	h := p.Engine("llama-rpc")
	h.HealthPort = 5
	if err := h.Validate(); err == nil || !strings.Contains(err.Error(), "health_port") {
		t.Errorf("health_port on an ordinary engine: %v", err)
	}
	h.HealthPort = 0
	h.HealthPath = ""
	if err := h.Validate(); err == nil {
		t.Error("an ordinary engine needs a health path")
	}
	h.HealthPath = "/health"
	h.Worker = &domain.WorkerLink{Peer: "p", Engine: "w", Port: 0}
	if err := h.Validate(); err == nil || !strings.Contains(err.Error(), "worker.port") {
		t.Errorf("worker port: %v", err)
	}
}

func TestLeaseDocIsAValidLease(t *testing.T) {
	p := workerPolicy()
	doc, err := domain.LeaseDoc(p.Engine("llama-rpc").Worker, &domain.WorkerSpec{ImageTag: "w1", Flags: map[string]domain.FlagEdit{"--threads": {Value: "3"}}}, "j1-w", "lease-head", "head/j1", 90, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := domain.ParseJob(doc, p)
	if err != nil {
		t.Fatalf("%v: %s", err, doc)
	}
	if spec.ID != "j1-w" || spec.Lease.TTLS != 90 || spec.Server.Engine != "rpc-worker" || spec.Server.Flags["--threads"].Value != "3" {
		t.Fatalf("%+v", spec)
	}
}

func TestAttachCheckEval(t *testing.T) {
	chk := &domain.AttachCheck{LogMatches: "RPC[0-9]+", LogNotMatches: "Failed to connect"}
	for _, tc := range []struct{ name, log, verdict, line string }{
		{"attached", "a\nusing device RPC0 (x)\nb", domain.AttachOK, ""},
		{"pending", "a\nb\n", domain.AttachPending, ""},
		{"failed", "a\n  Failed to connect to 127.0.0.1:1\nRPC0\n", domain.AttachFailed, "Failed to connect to 127.0.0.1:1"},
	} {
		if v, l := chk.Eval(tc.log); v != tc.verdict || l != tc.line {
			t.Errorf("%s: %q %q", tc.name, v, l)
		}
	}
	if v, _ := (&domain.AttachCheck{LogNotMatches: "bad"}).Eval("fine"); v != domain.AttachOK {
		t.Errorf("only a negative check: %q", v)
	}
	for _, bad := range []*domain.AttachCheck{{}, {LogMatches: "("}, {LogNotMatches: "x", WithinS: 601}} {
		if bad.Validate() == nil {
			t.Errorf("%+v should not validate", bad)
		}
	}
}
