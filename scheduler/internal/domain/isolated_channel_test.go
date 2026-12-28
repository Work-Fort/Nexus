// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"testing"
	"time"
)

func testCeiling() InferenceCeiling {
	return InferenceCeiling{Name: "local", Origin: "https://up.example:8443", CAFile: "/ca.pem", AuthEnv: "UP_KEY",
		Routes: []string{"/v1/chat/completions"}, Models: []string{"m1"}, MaxTokens: 100, MaxRequests: 10,
		MaxTokenBudget: 500, MaxConcurrency: 2, MaxRequestBytes: 1 << 20, IdleTimeout: time.Minute, TotalTimeout: time.Hour}
}

// KATA_OFFLINE never gets a guest data listener; KATA_INFERENCE needs an allowlisted endpoint.
func TestPlanInferenceChannel(t *testing.T) {
	ceilings := map[string]InferenceCeiling{"local": testCeiling()}
	p, err := PlanInferenceChannel(IsolationReq{Profile: IsolationProfileKataOffline}, ceilings)
	if err != nil || p.Mode != ChannelModeNone || p.Listener {
		t.Fatalf("offline: %+v %v", p, err)
	}
	if _, err := PlanInferenceChannel(IsolationReq{Profile: IsolationProfileKataOffline, InferenceEndpoint: "local"}, ceilings); !errors.Is(err, ErrChannelRefused) {
		t.Fatalf("offline with endpoint: %v", err)
	}
	p, err = PlanInferenceChannel(IsolationReq{Profile: IsolationProfileKataInference, InferenceEndpoint: "local"}, ceilings)
	if err != nil || p.Mode != ChannelModeSingleEndpoint || !p.Listener || p.Ceiling.Name != "local" {
		t.Fatalf("inference: %+v %v", p, err)
	}
	for _, ep := range []string{"", "other"} {
		if _, err := PlanInferenceChannel(IsolationReq{Profile: IsolationProfileKataInference, InferenceEndpoint: ep}, ceilings); !errors.Is(err, ErrChannelRefused) {
			t.Fatalf("endpoint %q: %v", ep, err)
		}
	}
	if _, err := PlanInferenceChannel(IsolationReq{Profile: 9}, ceilings); !errors.Is(err, ErrChannelRefused) {
		t.Fatal("unknown profile accepted")
	}
}

func TestInferenceCeilingValidate(t *testing.T) {
	if err := testCeiling().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*InferenceCeiling){
		"http origin":  func(c *InferenceCeiling) { c.Origin = "http://up.example" },
		"origin path":  func(c *InferenceCeiling) { c.Origin = "https://up.example/v1" },
		"origin user":  func(c *InferenceCeiling) { c.Origin = "https://u:p@up.example" },
		"prefix route": func(c *InferenceCeiling) { c.Routes = []string{"/v1/"} },
		"models route": func(c *InferenceCeiling) { c.Routes = []string{"/v1/models"} },
		"legacy route": func(c *InferenceCeiling) { c.Routes = []string{"/v1/completions"} },
		"no models":    func(c *InferenceCeiling) { c.Models = nil },
		"no ca":        func(c *InferenceCeiling) { c.CAFile = "" },
		"no auth":      func(c *InferenceCeiling) { c.AuthEnv = "" },
		"zero limit":   func(c *InferenceCeiling) { c.MaxConcurrency = 0 },
		"no timeout":   func(c *InferenceCeiling) { c.IdleTimeout = 0 },
	} {
		c := testCeiling()
		mut(&c)
		if err := c.Validate(); !errors.Is(err, ErrChannelRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestChannelGrantWithinCeiling(t *testing.T) {
	ok := ChannelGrant{SandboxGeneration: "g", MemberJobID: "j", Attempt: 1, Endpoint: "local",
		Route: "/v1/chat/completions", Models: []string{"m1"}, MaxTokens: 100, RequestBudget: 10, TokenBudget: 500, MaxConcurrency: 2}
	if err := ok.WithinCeiling(testCeiling()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*ChannelGrant){
		"endpoint":    func(g *ChannelGrant) { g.Endpoint = "x" },
		"route":       func(g *ChannelGrant) { g.Route = "/v1/responses" },
		"model":       func(g *ChannelGrant) { g.Models = []string{"m2"} },
		"tokens":      func(g *ChannelGrant) { g.MaxTokens = 101 },
		"requests":    func(g *ChannelGrant) { g.RequestBudget = 11 },
		"budget":      func(g *ChannelGrant) { g.TokenBudget = 501 },
		"concurrency": func(g *ChannelGrant) { g.MaxConcurrency = 3 },
		"generation":  func(g *ChannelGrant) { g.SandboxGeneration = "" },
		"attempt":     func(g *ChannelGrant) { g.Attempt = 0 },
	} {
		g := ok
		mut(&g)
		if err := g.WithinCeiling(testCeiling()); !errors.Is(err, ErrChannelRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInferenceChannelEnv(t *testing.T) {
	for _, p := range []uint32{0, 1023, KataControlPort} {
		if _, err := InferenceChannelEnv(p); !errors.Is(err, ErrChannelRefused) {
			t.Errorf("port %d accepted", p)
		}
	}
	env, err := InferenceChannelEnv(MinInferencePort)
	if err != nil || env[EnvVsockHostCID] != "2" || env[EnvVsockInferencePort] != "1025" || len(env) != 2 {
		t.Fatalf("env: %v %v", env, err)
	}
}
