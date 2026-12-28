// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

func runsAsNode() *app.VMService {
	return app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		DefaultImage: "localhost/app:latest", DefaultRuntime: "io.containerd.runc.v2",
	}))
}

// Without a policy, and with one that grants everything, the identity in
// runs_as is refused; the daemon itself, other identities and peers are not.
func TestRunsAsWithAndWithoutPolicy(t *testing.T) {
	ctx := context.Background()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["bot", "admin"], "capabilities": ["node:admin"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, policy := range map[string]*auth.PolicyEngine{"no policy": nil, "node:admin": pe} {
		t.Run(name, func(t *testing.T) {
			svc := runsAsNode()
			if policy != nil {
				svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return policy }))
			}
			vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "agent", RunsAs: "bot"})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.StartVM(ctx, vm.ID); err != nil {
				t.Fatal(err)
			}
			bot := auth.WithPrincipal(ctx, auth.Principal{Subject: "bot", AuthMethod: "apikey"})
			botCert := auth.WithPrincipal(ctx, auth.Principal{Subject: "bot", AuthMethod: "mtls"})
			if err := svc.StopVM(bot, vm.ID); !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("stop by the identity in the VM: %v", err)
			}
			if _, err := svc.UpdateRunsAs(botCert, vm.ID, ""); !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("clearing runs_as by that identity: %v", err)
			}
			if err := svc.DeleteVM(botCert, vm.ID); !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("delete by the identity in the VM: %v", err)
			}
			if _, _, err := svc.HeartbeatVM(bot, vm.ID); err != nil {
				t.Errorf("heartbeat: %v", err)
			}
			if _, err := svc.ExecVM(bot, vm.ID, []string{"true"}); err != nil {
				t.Errorf("exec: %v", err)
			}
			peer := auth.WithPrincipal(ctx, auth.Principal{Subject: "bot", PeerID: "bot", AuthMethod: "mtls", Groups: []string{"cluster:peers"}})
			if _, err := svc.UpdateStopGrace(peer, vm.ID, 30); err != nil {
				t.Errorf("a cluster peer: %v", err)
			}
			admin := auth.WithPrincipal(ctx, auth.Principal{Subject: "admin", AuthMethod: "apikey"})
			if err := svc.StopVM(admin, vm.ID); err != nil {
				t.Errorf("stop by another identity: %v", err)
			}
			if err := svc.StartVM(ctx, vm.ID); err != nil {
				t.Errorf("start by the daemon: %v", err)
			}
		})
	}
}

// A migration keeps runs_as, and the identity in it can't migrate its VM.
func TestRunsAsSurvivesMigration(t *testing.T) {
	ctx := context.Background()
	src, dst := runsAsNode(), runsAsNode()
	srv := httptest.NewServer(importHandler(dst))
	defer srv.Close()
	if _, err := src.CreateVM(ctx, domain.CreateVMParams{Name: "agent", RunsAs: "bot"}); err != nil {
		t.Fatal(err)
	}
	bot := auth.WithPrincipal(ctx, auth.Principal{Subject: "bot", AuthMethod: "apikey"})
	if _, err := src.MigrateVM(bot, "agent", "", srv.URL, false); !errors.Is(err, domain.ErrForbidden) {
		t.Errorf("migration by the identity in the VM: %v", err)
	}
	admin := auth.WithPrincipal(ctx, auth.Principal{Subject: "admin", AuthMethod: "apikey"})
	if _, err := src.MigrateVM(admin, "agent", "", srv.URL, false); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	moved, err := dst.GetVM(ctx, "agent")
	if err != nil || moved.RunsAs != "bot" {
		t.Fatalf("after migration: %+v, %v", moved, err)
	}
}

func TestValidateRunsAs(t *testing.T) {
	for id, ok := range map[string]bool{"": true, "bot": true, "agent-1@example.net": true, "a b": false, " bot": false, "bot\n": false} {
		if err := domain.ValidateRunsAs(id); (err == nil) != ok {
			t.Errorf("%q: %v", id, err)
		}
	}
}
