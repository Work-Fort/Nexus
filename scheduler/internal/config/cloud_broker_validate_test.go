// SPDX-License-Identifier: Apache-2.0

package config

import (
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

// config check and start both go through Validate: a broker accepts a shared
// host-network engine definition (it never runs there).
func TestValidateAcceptsHostNetworkEngineOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	if err := cloudCfg(t, brokerHostEngineDoc).Validate("config.yaml"); err != nil {
		t.Fatalf("host-network engine definition on a broker: %v", err)
	}
	for _, net := range []string{"network: bridge", "network: ns:/proc/1/ns/net", "network: container:other", "extra_run_args: [\"--pod\", \"p1\"]"} {
		doc := strings.Replace(brokerHostEngineDoc, "network: host", net+"\n    publish: [\"127.0.0.1:8080:8080\"]", 1)
		if err := cloudCfg(t, doc).Validate("config.yaml"); err != nil {
			t.Fatalf("%s engine definition on a broker: %v", net, err)
		}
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

// PUT /v1/config/engines validates the candidate through ValidateSnapshot, which keeps the
// bootstrap's cloud accounts: a broker accepts host-network and bridge engine definitions.
func TestValidateSnapshotAcceptsHostNetworkEngineOnBroker(t *testing.T) {
	stubCloudCredentials(t, nil)
	c := cloudCfg(t, cloudAccountDoc)
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatal(err)
	}
	tools := map[string]json.RawMessage{"some_tool": json.RawMessage(`{"argv":["python3"]}`)}
	for name, eng := range map[string]json.RawMessage{
		"host":   json.RawMessage(`{"models_root_host":"/m","image_name":"img","network":"host","allowed_flags":["--model"],"model_flags":["--model"]}`),
		"bridge": json.RawMessage(`{"models_root_host":"/m","image_name":"img","publish":["127.0.0.1:8080:8080"],"allowed_flags":["--model"],"model_flags":["--model"]}`),
		"pasta":  json.RawMessage(`{"models_root_host":"/m","image_name":"img","network":"pasta","publish":["127.0.0.1:8080:8080"],"allowed_flags":["--model"],"model_flags":["--model"]}`),
	} {
		if err := ValidateSnapshot(c, domain.DBConfigSnapshot{Tools: tools, Engines: map[string]json.RawMessage{"llama_server": eng}}); err != nil {
			t.Fatalf("%s engine on broker: %v", name, err)
		}
	}
}
