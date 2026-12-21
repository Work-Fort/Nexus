package service_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A job with --rpc (allowed by allowed_rpc_peers) is stored, and reading it back must not
// apply the submission policy: it can be listed, shown, ordered and cancelled.
func TestRPCJobStaysReadableAndCancellable(t *testing.T) {
	e := engineEnv(t)
	eng := e.cfg.Policy.Engines[domain.EngineLlamaServer]
	eng.AllowedFlags = append(eng.AllowedFlags, "--rpc")
	eng.AllowedRPCPeers = []string{"192.0.2.2:50052", "192.0.2.3:50052"}
	e.build()
	ctx := context.Background()

	srv := `{"engine":"llama-server","image_tag":"t1","flags":{"--model":"fam/m-Q4.gguf","--rpc":"192.0.2.2:50052,192.0.2.3:50052"}}`
	e.submit(e.doc("rpc1", srv, 0, "fake"))
	e.submit(e.doc("later", eng1, 0, "fake"))

	jobs, total, err := e.svc.List(ctx, domain.JobFilter{})
	if err != nil || total != 2 || len(jobs) != 2 {
		t.Fatalf("list: %v total=%d jobs=%d", err, total, len(jobs))
	}
	d, err := e.svc.Get(ctx, "rpc1")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if got := d.Job.Spec.Server.Flags["--rpc"].Value; got != "192.0.2.2:50052,192.0.2.3:50052" {
		t.Fatalf("--rpc = %q", got)
	}
	if _, err := e.svc.Cancel(ctx, "rpc1"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
}

// A rejected submission leaves no row.
func TestRejectedSubmitStoresNothing(t *testing.T) {
	e := engineEnv(t)
	bad := `{"engine":"llama-server","image_tag":"t1","flags":{"--model":"fam/m-Q4.gguf","--rpc":"192.0.2.9:1"}}`
	if _, err := e.svc.Submit(context.Background(), []byte(e.doc("bad", bad, 0, "fake"))); err == nil {
		t.Fatal("want a refusal")
	}
	if _, total, err := e.svc.List(context.Background(), domain.JobFilter{}); err != nil || total != 0 {
		t.Fatalf("list: %v total=%d", err, total)
	}
}
