package domain_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func rpcPolicy(peers []string, allowRPC bool) *domain.Policy {
	p := testkit.Policy(8080)
	e := p.Engine("llama-server")
	e.AllowedRPCPeers = peers
	if allowRPC {
		e.AllowedFlags = append(e.AllowedFlags, "--rpc")
	}
	return p
}

func rpcJob(v string) []byte {
	return engineJob(`{"engine":"llama-server","image_tag":"t1","flags":{"--rpc":` + v + `},"memory_gib":10}`)
}

func TestEngineAllowedRPCPeersValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(e *domain.EngineSettings)
		want string
	}{
		"valid mix": {func(e *domain.EngineSettings) {
			e.AllowedRPCPeers = []string{"192.0.2.2:50052", "[::1]:50052", "node-a.example:1"}
		}, ""},
		"valid with flag": {func(e *domain.EngineSettings) {
			e.AllowedRPCPeers = []string{"192.0.2.2:50052"}
			e.AllowedFlags = append(e.AllowedFlags, "--rpc")
		}, ""},
		"no port":      {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{"192.0.2.2"} }, "host:port"},
		"port zero":    {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{"192.0.2.2:0"} }, "host:port"},
		"port too big": {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{"192.0.2.2:65536"} }, "host:port"},
		"empty host":   {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{":50052"} }, "host:port"},
		"space":        {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{" 192.0.2.2:50052"} }, "host:port"},
		"comma":        {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{"a,b:50052"} }, "host:port"},
		"duplicate":    {func(e *domain.EngineSettings) { e.AllowedRPCPeers = []string{"192.0.2.2:50052", "192.0.2.2:50052"} }, "twice"},
		"worker block": {func(e *domain.EngineSettings) {
			e.AllowedRPCPeers = []string{"192.0.2.2:50052"}
			e.Worker = &domain.WorkerLink{}
		}, "allowed_rpc_peers"},
		"role worker": {func(e *domain.EngineSettings) {
			e.AllowedRPCPeers = []string{"192.0.2.2:50052"}
			e.Role = domain.EngineRoleWorker
		}, "allowed_rpc_peers"},
		"rpc flag without peers": {func(e *domain.EngineSettings) { e.AllowedFlags = append(e.AllowedFlags, "--rpc") }, "may never be allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			e := testkit.Engine()
			tc.mut(e)
			err := e.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEngineRPCFlagJobs(t *testing.T) {
	peers := []string{"192.0.2.2:50052", "192.0.2.3:50052", "[::1]:50052"}
	for name, tc := range map[string]struct {
		peers []string
		allow bool
		job   string
		want  string
	}{
		"single":              {peers, false, `"192.0.2.2:50052"`, ""},
		"single, flag listed": {peers, true, `"192.0.2.3:50052"`, ""},
		"multi":               {peers, false, `"192.0.2.2:50052,192.0.2.3:50052"`, ""},
		"ipv6":                {peers, false, `"[::1]:50052"`, ""},
		"unlisted":            {peers, false, `"192.0.2.9:50052"`, "192.0.2.9:50052 is not in allowed_rpc_peers"},
		"duplicate":           {peers, false, `"192.0.2.2:50052,192.0.2.2:50052"`, "twice"},
		"trailing comma":      {peers, false, `"192.0.2.2:50052,"`, "empty endpoint"},
		"leading comma":       {peers, false, `",192.0.2.2:50052"`, "empty endpoint"},
		"double comma":        {peers, false, `"192.0.2.2:50052,,192.0.2.3:50052"`, "empty endpoint"},
		"bare true":           {peers, false, `true`, "comma separated"},
		"empty":               {peers, false, `""`, "comma separated"},
		"whitespace":          {peers, false, `"192.0.2.2:50052 192.0.2.3:50052"`, "comma separated"},
		"no peers":            {nil, false, `"192.0.2.2:50052"`, "may not be set by a job"},
	} {
		t.Run(name, func(t *testing.T) {
			job, err := domain.ParseJob(rpcJob(tc.job), rpcPolicy(tc.peers, tc.allow))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				p := rpcPolicy(tc.peers, tc.allow)
				argv, err := domain.BuildEngineArgv(p.Engine("llama-server"), job.Server, "job1")
				if err != nil {
					t.Fatal(err)
				}
				joined := strings.Join(argv, " ")
				if !strings.Contains(joined, "--rpc "+strings.Trim(tc.job, `"`)) {
					t.Errorf("argv lacks --rpc value: %q", joined)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRPCForbiddenWithoutPeersEvenForAnyEngine(t *testing.T) {
	if !domain.ForbiddenEngineFlag("--rpc") {
		t.Fatal("--rpc must stay forbidden by default")
	}
}

func TestEngineInfoListsAllowedRPCPeers(t *testing.T) {
	p := rpcPolicy([]string{"192.0.2.2:50052"}, false)
	engines := p.EngineInfosForTest()
	found := false
	for _, e := range engines {
		if e.Name == "llama-server" {
			found = len(e.AllowedRPCPeers) == 1 && e.AllowedRPCPeers[0] == "192.0.2.2:50052"
		}
	}
	if !found {
		t.Errorf("engines: %+v", engines)
	}
}
