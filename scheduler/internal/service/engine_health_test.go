package service

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/netprobe"
)

func TestEngineUp_HostNetworkAndTCPHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	httpPort, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	tcpPort := ln.Addr().(*net.TCPAddr).Port

	r := &Runner{
		cfg:   Config{Policy: &domain.Policy{ServerBaseURL: "http://127.0.0.1:9999"}},
		probe: netprobe.New(),
	}

	hostHTTP := &domain.EngineSettings{
		Name:          "vllm-host",
		Network:       "host",
		ContainerPort: httpPort,
		HealthPath:    "/readyz",
	}
	if !r.engineUp(context.Background(), hostHTTP) {
		t.Fatal("expected host-networked HTTP engine to probe 127.0.0.1:<container_port>/readyz")
	}

	hostWrongPath := &domain.EngineSettings{
		Name:          "vllm-host-bad",
		Network:       "host",
		ContainerPort: httpPort,
		HealthPath:    "/wrong",
	}
	if r.engineUp(context.Background(), hostWrongPath) {
		t.Fatal("expected 503 path on host-networked engine to return false")
	}

	tcpEngine := &domain.EngineSettings{
		Name:          "rpc-tcp",
		Network:       "host",
		ContainerPort: tcpPort,
		HealthCheck:   domain.HealthCheckTCP,
	}
	if !r.engineUp(context.Background(), tcpEngine) {
		t.Fatal("expected TCP-checked engine to succeed against listening port")
	}
}
