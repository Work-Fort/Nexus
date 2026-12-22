// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const brokerHostEngineDoc = cloudAccountDoc + `engines:
  llama_server:
    models_root_host: /path/to/models
    image_name: localhost/llamacpp-image
    network: host
    allowed_flags: ["--model"]
    model_flags: ["--model"]
`

func wantHostNetRefusal(t *testing.T, err error, sub string) {
	t.Helper()
	if !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
		t.Fatalf("want host-network refusal, got %v", err)
	}
	wantCloudErr(t, err, sub)
}

// config check and start both go through Validate: a broker refuses a host-network engine.
func TestValidateRefusesHostNetworkEngineOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	wantHostNetRefusal(t, cloudCfg(t, brokerHostEngineDoc).Validate("config.yaml"), `engine "llama_server"`)

	plain := validCfg(load(t, "tools:\n  some_tool:\n    argv: [python3]\n"+brokerHostEngineDoc[len(cloudAccountDoc):]))
	if err := plain.Validate("config.yaml"); err != nil {
		t.Fatalf("host-network engine on a node without a cloud account: %v", err)
	}
}

func TestValidateRefusesRDMAOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	c := cloudCfg(t, cloudAccountDoc)
	c.RDMA = &RDMAConfig{Enabled: true}
	wantHostNetRefusal(t, c.Validate("config.yaml"), "rdma gang")
	c.RDMA.Enabled = false
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("rdma disabled on broker: %v", err)
	}
}

func TestCheckCloudBrokerRefusesHostNetworkProfile(t *testing.T) {
	c := &Config{Builds: &BuildsConfig{Profiles: map[string]*BuildProfileConfig{
		"plain":   {Image: "img"},
		"hostnet": {Image: "img", Network: "host"},
	}}}
	if err := c.CheckCloudBrokerWorkloads(false); err != nil {
		t.Fatalf("non-cloud node: %v", err)
	}
	err := c.CheckCloudBrokerWorkloads(true)
	wantHostNetRefusal(t, err, `build profile "hostnet"`)
	if s := err.Error(); strings.Contains(s, `"plain"`) {
		t.Errorf("plain profile refused: %v", err)
	}
}

// PUT /v1/config/engines validates the candidate through ValidateSnapshot, which keeps the
// bootstrap's cloud accounts: a broker refuses the host-network engine.
func TestValidateSnapshotRefusesHostNetworkEngineOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	c := cloudCfg(t, cloudAccountDoc)
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatal(err)
	}
	tools := map[string]json.RawMessage{"some_tool": json.RawMessage(`{"argv":["python3"]}`)}
	host := json.RawMessage(`{"models_root_host":"/m","image_name":"img","network":"host","allowed_flags":["--model"],"model_flags":["--model"]}`)
	pasta := json.RawMessage(`{"models_root_host":"/m","image_name":"img","network":"pasta","publish":["127.0.0.1:8080:8080"],"allowed_flags":["--model"],"model_flags":["--model"]}`)
	if err := ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": pasta}}); err != nil {
		t.Fatalf("pasta engine on broker: %v", err)
	}
	bridge := json.RawMessage(`{"models_root_host":"/m","image_name":"img","publish":["127.0.0.1:8080:8080"],"allowed_flags":["--model"],"model_flags":["--model"]}`)
	if err := ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": bridge}}); !errors.Is(err, domain.ErrEngineNetworkOnCloudNode) {
		t.Fatalf("default-network engine on broker: want refusal, got %v", err)
	}
	wantHostNetRefusal(t, ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": host}}), `engine "llama_server"`)
}

// An engine joining another namespace (ns:, container:, --pod) may join the
// host's, so a broker refuses it like host networking.
func TestValidateRefusesNetNSJoiningEngineOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	for _, net := range []string{"network: ns:/proc/1/ns/net", "network: container:other", "extra_run_args: [\"--pod\", \"p1\"]"} {
		doc := strings.Replace(brokerHostEngineDoc, "network: host", net, 1)
		wantHostNetRefusal(t, cloudCfg(t, doc).CheckCloudBrokerWorkloads(true), `engine "llama_server"`)
	}
}

// PUT (ValidateSnapshot) refuses an engine attaching a macvlan or ipvlan Podman
// network on a broker, through the injectable driver lister.
func TestValidateSnapshotRefusesBypassNetworkEngineOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	orig := EngineNetworkDrivers
	t.Cleanup(func() { EngineNetworkDrivers = orig })
	EngineNetworkDrivers = func(context.Context) (map[string]string, error) {
		return map[string]string{"lan": "macvlan"}, nil
	}
	c := cloudCfg(t, cloudAccountDoc)
	tools := map[string]json.RawMessage{"some_tool": json.RawMessage(`{"argv":["python3"]}`)}
	eng := func(net string) json.RawMessage {
		return json.RawMessage(`{"models_root_host":"/m","image_name":"img","network":"` + net + `","publish":["127.0.0.1:8080:8080"],"allowed_flags":["--model"],"model_flags":["--model"]}`)
	}
	if err := ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": eng("llm")}}); !errors.Is(err, domain.ErrEngineNetworkOnCloudNode) {
		t.Fatalf("named network engine on broker: want refusal, got %v", err)
	}
	if err := ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": eng("pasta")}}); err != nil {
		t.Fatalf("pasta engine on broker: %v", err)
	}
	err := ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": eng("lan")}})
	if !errors.Is(err, rootdomain.ErrBypassNetworkOnCloudNode) {
		t.Fatalf("want macvlan refusal, got %v", err)
	}
	wantCloudErr(t, err, `engine "llama_server"`)

	// a node without a cloud account never asks for the drivers
	EngineNetworkDrivers = func(context.Context) (map[string]string, error) {
		t.Fatal("lister called on a node without a cloud account")
		return nil, nil
	}
	if err := (&Config{}).CheckCloudBrokerWorkloads(false); err != nil {
		t.Fatal(err)
	}
}
