// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestLauncherClientEnvHandoff(t *testing.T) {
	in, err := InferenceChannelEnv(1025)
	if err != nil {
		t.Fatal(err)
	}
	in["PATH"] = "/usr/bin"
	out, err := LauncherClientEnv(in, "ADJUTANT", 512, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if out["ADJUTANT_OPENAI_BASE_URL"] != "vsock://2:1025/v1" {
		t.Fatalf("base url %q", out["ADJUTANT_OPENAI_BASE_URL"])
	}
	if out["ADJUTANT_MAX_OUTPUT_TOKENS"] != "512" {
		t.Fatalf("max output %q, want grant cap 512", out["ADJUTANT_MAX_OUTPUT_TOKENS"])
	}
	if out["PATH"] != "/usr/bin" {
		t.Fatal("unrelated env dropped")
	}
	for k, v := range out {
		if strings.HasPrefix(k, "NEXUS_") {
			t.Fatalf("NEXUS_* var %s survived the handoff", k)
		}
		if strings.Contains(strings.ToLower(v), "http") || strings.Contains(k, "KEY") || strings.Contains(k, "TOKEN=") {
			t.Fatalf("unexpected credential or URL %s=%s", k, v)
		}
	}
	if _, ok := in[EnvVsockHostCID]; !ok {
		t.Fatal("input env mutated")
	}
}

func TestLauncherClientEnvRefuses(t *testing.T) {
	good := func() map[string]string {
		return map[string]string{EnvVsockHostCID: "2", EnvVsockInferencePort: "1025"}
	}
	for name, tc := range map[string]struct {
		env        map[string]string
		grant, max int
	}{
		"missing cid":  {map[string]string{EnvVsockInferencePort: "1025"}, 10, 10},
		"wrong cid":    {map[string]string{EnvVsockHostCID: "3", EnvVsockInferencePort: "1025"}, 10, 10},
		"control port": {map[string]string{EnvVsockHostCID: "2", EnvVsockInferencePort: "1024"}, 10, 10},
		"low port":     {map[string]string{EnvVsockHostCID: "2", EnvVsockInferencePort: "80"}, 10, 10},
		"missing port": {map[string]string{EnvVsockHostCID: "2"}, 10, 10},
		"garbage port": {map[string]string{EnvVsockHostCID: "2", EnvVsockInferencePort: "x"}, 10, 10},
		"zero grant":   {good(), 0, 10},
		"zero max out": {good(), 10, 0},
	} {
		if _, err := LauncherClientEnv(tc.env, "ADJUTANT", tc.grant, tc.max); !errors.Is(err, ErrChannelRefused) {
			t.Errorf("%s: %v, want ErrChannelRefused", name, err)
		}
	}
}
