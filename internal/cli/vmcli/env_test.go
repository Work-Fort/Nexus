// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type envCall struct {
	Method string
	Body   map[string]any
}

func runEnvCmd(t *testing.T, args ...string) ([]envCall, error) {
	t.Helper()
	var calls []envCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := envCall{Method: r.Method}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			if err := json.Unmarshal(b, &c.Body); err != nil {
				t.Errorf("decode body: %v", err)
			}
		}
		calls = append(calls, c)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"vm-1","name":"alpha","env":{"A":"1"}}`)
	}))
	t.Cleanup(srv.Close)

	rt := &Runtime{Addr: srv.URL, JSON: true}
	cmd := newEnvCmd(rt)
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	return calls, cmd.Execute()
}

func TestEnvCmdSetsWithPatch(t *testing.T) {
	calls, err := runEnvCmd(t, "alpha", "A=1", "EMPTY=", "--unset", "OLD")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(calls) != 1 || calls[0].Method != http.MethodPatch {
		t.Fatalf("calls = %+v, want one PATCH", calls)
	}
	want := map[string]any{
		"set":   map[string]any{"A": "1", "EMPTY": ""},
		"unset": []any{"OLD"},
	}
	if !reflect.DeepEqual(calls[0].Body, want) {
		t.Errorf("body = %v, want %v", calls[0].Body, want)
	}
}

func TestEnvCmdUnsetOnly(t *testing.T) {
	calls, err := runEnvCmd(t, "alpha", "--unset", "X", "--unset", "Y")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(calls) != 1 || calls[0].Method != http.MethodPatch {
		t.Fatalf("calls = %+v, want one PATCH", calls)
	}
	if !reflect.DeepEqual(calls[0].Body, map[string]any{"unset": []any{"X", "Y"}}) {
		t.Errorf("body = %v", calls[0].Body)
	}
}

func TestEnvCmdReplaceUsesPut(t *testing.T) {
	calls, err := runEnvCmd(t, "alpha", "--replace", "A=1")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(calls) != 1 || calls[0].Method != http.MethodPut {
		t.Fatalf("calls = %+v, want one PUT", calls)
	}
	if !reflect.DeepEqual(calls[0].Body, map[string]any{"env": map[string]any{"A": "1"}}) {
		t.Errorf("body = %v", calls[0].Body)
	}
}

func TestEnvCmdShowIsGet(t *testing.T) {
	calls, err := runEnvCmd(t, "alpha")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(calls) != 1 || calls[0].Method != http.MethodGet {
		t.Fatalf("calls = %+v, want one GET", calls)
	}
}

func TestEnvCmdRejectsBadCombinations(t *testing.T) {
	for _, args := range [][]string{
		{"alpha", "--clear", "A=1"},
		{"alpha", "--clear", "--unset", "A"},
		{"alpha", "--replace", "A=1", "--unset", "B"},
		{"alpha", "--replace"},
		{"alpha", "NOEQUALS"},
		{"alpha", "=v"},
	} {
		t.Run(strings.Join(args[1:], " "), func(t *testing.T) {
			calls, err := runEnvCmd(t, args...)
			if err == nil {
				t.Fatal("expected error")
			}
			if len(calls) != 0 {
				t.Errorf("sent %d requests on invalid input", len(calls))
			}
		})
	}
}
