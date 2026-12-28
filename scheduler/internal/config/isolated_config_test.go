package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const inferenceDoc = `scheduler:
  isolated:
    inference_endpoints:
      main:
        origin: https://models.example.org:8443
        ca_file: /etc/nexus/models-ca.pem
        auth_env: MODELS_TOKEN
        routes: [/v1/chat/completions]
        models: [small]
        max_tokens: 1000
        max_requests: 10
        max_token_budget: 5000
        max_concurrency: 2
        max_request_bytes: 65536
        idle_timeout: 30s
        total_timeout: 10m
`

func loadInference(t *testing.T, doc string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestIsolatedInferenceEndpointsLoad(t *testing.T) {
	c, err := loadInference(t, inferenceDoc)
	if err != nil {
		t.Fatal(err)
	}
	e := c.Isolated.InferenceEndpoints["main"]
	if e.Name != "main" || e.IdleTimeout != 30*time.Second || e.TotalTimeout != 10*time.Minute || e.MaxRequestBytes != 65536 {
		t.Fatalf("ceiling: %+v", e)
	}
}

func TestIsolatedInferenceEndpointsInvalidFailsLoad(t *testing.T) {
	for name, r := range map[string][2]string{
		"http origin": {"https://models", "http://models"},
		"route":       {"/v1/chat/completions", "/v1/completions"},
		"zero limit":  {"max_requests: 10", "max_requests: 0"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadInference(t, strings.Replace(inferenceDoc, r[0], r[1], 1))
			if !errors.Is(err, domain.ErrChannelRefused) {
				t.Fatalf("load: %v", err)
			}
		})
	}
}
