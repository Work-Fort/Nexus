// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
)

// execDaemon answers every exec stream with serve.
func execDaemon(t *testing.T, serve func(*websocket.Conn, *http.Request)) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		serve(ws, r)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, WithBearerToken("tok"))
}

func readClientMessage(t *testing.T, ws *websocket.Conn) *nexusv1.ExecStreamClientMessage {
	kind, data, err := ws.ReadMessage()
	m := &nexusv1.ExecStreamClientMessage{}
	if err != nil || kind != websocket.BinaryMessage || proto.Unmarshal(data, m) != nil {
		t.Errorf("read: kind %d, %v", kind, err)
	}
	return m
}

// Proto's contract vectors: what the client makes of each stream.
func TestExecStreamBinaryOutcomes(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Fatalf("Proto module not found: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "contract-tests", "nexus_exec_stream.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Messages []struct {
			ID  string `json:"id"`
			Hex string `json:"binary_hex"`
		} `json:"server_messages"`
		Outcomes []struct {
			ID        string   `json:"id"`
			Messages  []string `json:"messages"`
			Valid     bool     `json:"valid"`
			Success   bool     `json:"success"`
			Cancelled bool     `json:"cancelled"`
			Error     string   `json:"error"`
		} `json:"outcomes"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Outcomes) == 0 {
		t.Fatalf("read vectors: %v", err)
	}
	msgs := map[string][]byte{}
	for _, m := range file.Messages {
		if msgs[m.ID], err = hex.DecodeString(m.Hex); err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range file.Outcomes {
		t.Run(o.ID, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := execDaemon(t, func(ws *websocket.Conn, _ *http.Request) {
				if readClientMessage(t, ws).GetStart() == nil {
					t.Error("the first message is not start")
				}
				if o.Cancelled {
					cancel()
					if !readClientMessage(t, ws).GetCancel() {
						t.Error("no cancel was sent")
					}
				}
				for _, id := range o.Messages {
					if err := ws.WriteMessage(websocket.BinaryMessage, msgs[id]); err != nil {
						t.Error(err)
					}
				}
			})
			res, err := c.ExecStreamBinary(ctx, "vm", ExecStreamOptions{Cmd: []string{"x"}}, io.Discard, io.Discard)
			if got := err == nil && res.Success(); got != o.Success {
				t.Errorf("success = %v (%+v, %v), want %v", got, res, err, o.Success)
			}
			if o.Cancelled && !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
			if !o.Valid && err == nil {
				t.Error("a stream that breaks the contract gave no error")
			}
			var execErr *ExecStreamError
			if errors.As(err, &execErr) != (o.Error != "") || (execErr != nil && execErr.Code != o.Error) {
				t.Errorf("err = %v, want code %q", err, o.Error)
			}
		})
	}
}

// Stdin that can't be read cancels the command instead of ending its input.
func TestExecStreamBinaryStdinFailure(t *testing.T) {
	broken := errors.New("disk gone")
	var last *nexusv1.ExecStreamClientMessage
	c := execDaemon(t, func(ws *websocket.Conn, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("Origin") != "" {
			t.Errorf("headers %v", r.Header)
		}
		for last = readClientMessage(t, ws); !last.GetCancel() && !last.GetStdinEof() && !t.Failed(); {
			last = readClientMessage(t, ws)
		}
		ws.WriteMessage(websocket.BinaryMessage, []byte{0x1a, 0}) //nolint:errcheck // exit 0
	})
	res, err := c.ExecStreamBinary(context.Background(), "vm", ExecStreamOptions{Cmd: []string{"x"},
		Stdin: io.MultiReader(strings.NewReader("part"), iotest.ErrReader(broken))}, nil, nil)
	if !errors.Is(err, broken) || res.ExitCode != -1 || !last.GetCancel() {
		t.Errorf("%+v, %v; last message %v", res, err, last)
	}
}

func TestExecStreamBinaryRefusesBadTimeout(t *testing.T) {
	for _, d := range []time.Duration{-1, 1 << 62} {
		if _, err := New("http://daemon.invalid").ExecStreamBinary(context.Background(), "vm", ExecStreamOptions{Timeout: d}, nil, nil); err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Errorf("timeout %d: %v", d, err)
		}
	}
}
