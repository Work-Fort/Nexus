// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

const busyCgroup = "cgroup.procs: Device or resource busy"

// failingExec can't start any command.
type failingExec struct{ *mockRuntime }

func (failingExec) Exec(context.Context, string, []string) (*domain.ExecResult, error) {
	return nil, errors.New("start exec: " + busyCgroup)
}

func (failingExec) ExecStream(context.Context, string, []string, io.Writer, io.Writer) (int, error) {
	return -1, errors.New("start exec: " + busyCgroup)
}

func (failingExec) ExecConsole(context.Context, string, []string, uint16, uint16) (*domain.ConsoleSession, error) {
	return nil, errors.New("start exec: " + busyCgroup)
}

func TestExecStartErrorReachesCaller(t *testing.T) {
	ctx := context.Background()
	svc := app.NewVMService(newMockStore(), failingExec{newMockRuntime()}, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc"}))
	for _, name := range []string{"box", "stopped"} {
		if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.StartVM(ctx, "box"); err != nil {
		t.Fatal(err)
	}
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	srv := httptest.NewServer(httpapi.NewHandler(svc, health))
	t.Cleanup(srv.Close)
	c := client.New(srv.URL)

	if _, err := c.ExecVM(ctx, "box", []string{"x"}); err == nil || !strings.Contains(err.Error(), busyCgroup) {
		t.Errorf("exec err = %v, want the reason", err)
	}
	code, err := c.ExecStreamVM(ctx, "box", []string{"x"}, io.Discard, io.Discard)
	if code != -1 || err == nil || !strings.Contains(err.Error(), busyCgroup) {
		t.Errorf("exec stream = %d, %v, want the reason", code, err)
	}
	if _, err := c.ExecStreamVM(ctx, "stopped", []string{"x"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "invalid state") {
		t.Errorf("exec stream in a stopped VM: err = %v, want the reason", err)
	}

	resp, err := srv.Client().Get(srv.URL + "/v1/vms/box/console")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body bytes.Buffer
	body.ReadFrom(resp.Body) //nolint:errcheck
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body.String(), busyCgroup) {
		t.Errorf("console = %d %q, want the reason", resp.StatusCode, body.String())
	}
}
