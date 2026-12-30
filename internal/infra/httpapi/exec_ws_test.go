// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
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
	"sync"
	"testing"
	"testing/synctest"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

type wsExec = func(ctx context.Context, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error)

type wsRuntime struct {
	*mockRuntime
	exec wsExec
}

func (r *wsRuntime) ExecStreamWithOptions(ctx context.Context, _ string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	return r.exec(ctx, opts, stdout, stderr)
}

func wsNode(t *testing.T, limits domain.ExecLimits, run wsExec) *httptest.Server {
	t.Helper()
	return execNodeOn(t, false, nil, &wsRuntime{newMockRuntime(), run}, true, limits)
}

// untilKilled runs until it is killed, which takes a moment, as in a real VM.
func untilKilled(ctx context.Context, _ domain.ExecStreamOptions, _, _ io.Writer) (domain.ExecStreamResult, error) {
	<-ctx.Done()
	time.Sleep(time.Second)
	return domain.ExecStreamResult{ExitCode: -1}, ctx.Err()
}

func dialExec(t *testing.T, srv *httptest.Server, vm string, hdr http.Header) (*websocket.Conn, int) {
	t.Helper()
	tr := srv.Client().Transport.(*http.Transport)
	// A small write buffer splits each larger message into frames.
	d := websocket.Dialer{NetDialContext: tr.DialContext, WriteBufferSize: 64}
	ws, resp, err := d.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/v1/vms/"+vm+"/exec/stream", hdr)
	if err != nil {
		if resp == nil {
			t.Fatal(err)
		}
		return nil, resp.StatusCode
	}
	t.Cleanup(func() { ws.Close() })
	return ws, resp.StatusCode
}

func clientMsg(t *testing.T, m *nexusv1.ExecStreamClientMessage) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func startMsg(t *testing.T, s *nexusv1.ExecStreamStart) []byte {
	return clientMsg(t, &nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_Start{Start: s}})
}

func stdinMsg(t *testing.T, p []byte) []byte {
	return clientMsg(t, &nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_Stdin{Stdin: p}})
}

func cancelMsg(t *testing.T) []byte {
	return clientMsg(t, &nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_Cancel{Cancel: true}})
}

func sendRaw(t *testing.T, ws *websocket.Conn, msgs ...[]byte) {
	t.Helper()
	for _, m := range msgs {
		w, err := ws.NextWriter(websocket.BinaryMessage)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// received is a whole stream, which must end with one terminal message and an
// orderly close.
type received struct {
	stdout, stderr bytes.Buffer
	exit           *nexusv1.ExecStreamExit
	err            *nexusv1.ExecStreamError
}

func receive(t *testing.T, ws *websocket.Conn) *received {
	t.Helper()
	var r received
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			if !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				t.Errorf("the stream ended with %v", err)
			}
			if r.exit == nil && r.err == nil {
				t.Fatal("no terminal message")
			}
			return &r
		}
		var m nexusv1.ExecStreamServerMessage
		if err := proto.Unmarshal(data, &m); err != nil || kind != websocket.BinaryMessage {
			t.Fatalf("message of kind %d: %v", kind, err)
		}
		if r.exit != nil || r.err != nil {
			t.Fatalf("%v follows the terminal message", &m)
		}
		switch p := m.GetPayload().(type) {
		case *nexusv1.ExecStreamServerMessage_Stdout:
			r.stdout.Write(p.Stdout)
		case *nexusv1.ExecStreamServerMessage_Stderr:
			r.stderr.Write(p.Stderr)
		case *nexusv1.ExecStreamServerMessage_Exit:
			r.exit = p.Exit
		case *nexusv1.ExecStreamServerMessage_Error:
			r.err = p.Error
		default:
			t.Fatal("message without a payload")
		}
	}
}

func allBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// Raw bytes go both ways, directly and through another node, past every
// timeout of the servers and the client.
func TestExecBinaryRoundTrip(t *testing.T) {
	in, errOut := allBytes(300<<10), bytes.Repeat([]byte{0xff, 0, 0xc3, 0x28}, 20<<10)
	for _, forwarded := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "forwarded"}[forwarded], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var got domain.ExecStreamOptions
				srv := wsNode(t, domain.DefaultExecLimits(), func(ctx context.Context, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
					got = opts
					var wg sync.WaitGroup
					wg.Go(func() { stderr.Write(errOut) }) //nolint:errcheck
					_, err := io.Copy(stdout, opts.Stdin)
					wg.Wait()
					// Output still flows after stdin has ended.
					if err == nil {
						err = quiet(ctx)
					}
					io.WriteString(stdout, "end") //nolint:errcheck
					return domain.ExecStreamResult{ExitCode: 3}, err
				})
				if forwarded {
					srv = execNodeOn(t, false, fixedPeer{srv}, newMockRuntime(), false, domain.DefaultExecLimits())
				}
				var stdout, stderr bytes.Buffer
				res, err := execClient(srv).ExecStreamBinary(context.Background(), "box", client.ExecStreamOptions{
					Cmd: []string{"tar", "-x"}, Cwd: "/srv", Env: map[string]string{"A": "b"},
					Stdin: bytes.NewReader(in), Timeout: 1500 * time.Millisecond,
				}, &stdout, &stderr)
				if err != nil || res != (client.ExecStreamResult{ExitCode: 3}) || res.Success() {
					t.Fatalf("result %+v, %v", res, err)
				}
				if !bytes.Equal(stdout.Bytes(), append(bytes.Clone(in), "end"...)) || !bytes.Equal(stderr.Bytes(), errOut) {
					t.Errorf("stdout %d bytes, stderr %d bytes differ", stdout.Len(), stderr.Len())
				}
				if strings.Join(got.Cmd, " ") != "tar -x" || got.Cwd != "/srv" || got.Env["A"] != "b" || got.Timeout != 2*time.Second {
					t.Errorf("the runtime got %+v", got)
				}
			})
		})
	}
}

// Proto's contract vectors: each order of messages is taken, or refused with
// the code they name.
func TestExecContractSequences(t *testing.T) {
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
		} `json:"client_messages"`
		Sequences []struct {
			ID       string   `json:"id"`
			Messages []string `json:"messages"`
			Error    string   `json:"error"`
		} `json:"client_sequences"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Sequences) == 0 {
		t.Fatalf("read vectors: %v", err)
	}
	msgs := map[string][]byte{}
	for _, m := range file.Messages {
		if msgs[m.ID], err = hex.DecodeString(m.Hex); err != nil {
			t.Fatal(err)
		}
	}
	for _, seq := range file.Sequences {
		t.Run(seq.ID, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := wsNode(t, domain.DefaultExecLimits(), untilKilled)
				ws, _ := dialExec(t, srv, "box", nil)
				cancelled := false
				for _, id := range seq.Messages {
					sendRaw(t, ws, msgs[id])
					cancelled = cancelled || id == "cancel"
				}
				if seq.Error == "" && !cancelled {
					synctest.Wait() // everything was read, and the command still runs
					sendRaw(t, ws, cancelMsg(t))
				}
				r := receive(t, ws)
				if r.err.GetCode() != seq.Error {
					t.Errorf("error %v, want code %q", r.err, seq.Error)
				}
				if seq.Error == "" && r.exit.GetExitCode() != -1 {
					t.Errorf("exit %v after a cancel", r.exit)
				}
			})
		})
	}
}

func TestExecStreamRejections(t *testing.T) {
	small := domain.ExecLimits{MaxInputBytes: 10, MaxOutputBytes: 10, MaxMessageBytes: 200}
	start := startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}})
	for name, c := range map[string]struct {
		vm   string
		msgs [][]byte
		code string
	}{
		// The command never takes its stdin, so the limits hold on arrival.
		"stdin over the limit":      {"box", [][]byte{start, stdinMsg(t, allBytes(6)), stdinMsg(t, allBytes(5))}, "input_limit_exceeded"},
		"message over the limit":    {"box", [][]byte{start, stdinMsg(t, allBytes(500))}, "message_too_large"},
		"start over the limit":      {"box", [][]byte{startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{strings.Repeat("x", 201)}})}, "message_too_large"},
		"output limit over the cap": {"box", [][]byte{startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}, MaxOutputBytes: 11})}, "invalid_argument"},
		"relative cwd":              {"box", [][]byte{startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}, Cwd: "a"})}, "invalid_argument"},
		"not a message":             {"box", [][]byte{{0xff}}, "protocol_error"},
		"no start in time":          {"box", nil, "protocol_error"},
		"no such VM":                {"nope", [][]byte{start}, "not_found"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ws, _ := dialExec(t, wsNode(t, small, untilKilled), c.vm, nil)
				sendRaw(t, ws, c.msgs...)
				if r := receive(t, ws); r.err.GetCode() != c.code || r.err.GetMessage() == "" {
					t.Errorf("exit %v, error %v; want code %s", r.exit, r.err, c.code)
				}
			})
		})
	}
	t.Run("text message", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ws, _ := dialExec(t, wsNode(t, small, untilKilled), "box", nil)
			if err := ws.WriteMessage(websocket.TextMessage, start); err != nil {
				t.Fatal(err)
			}
			if r := receive(t, ws); r.err.GetCode() != "protocol_error" {
				t.Errorf("exit %v, error %v", r.exit, r.err)
			}
		})
	})
	t.Run("stdin just fits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv := wsNode(t, small, func(_ context.Context, opts domain.ExecStreamOptions, stdout, _ io.Writer) (domain.ExecStreamResult, error) {
				_, err := io.Copy(stdout, opts.Stdin)
				return domain.ExecStreamResult{}, err
			})
			res, err := execClient(srv).ExecStreamBinary(context.Background(), "box",
				client.ExecStreamOptions{Cmd: []string{"x"}, Stdin: bytes.NewReader(allBytes(10))}, nil, nil)
			if err != nil || !res.Success() {
				t.Errorf("%+v, %v", res, err)
			}
		})
	})
}

func TestExecStreamFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code string
	}{
		"stopped":         {domain.ErrInvalidState, "internal"}, // the runtime's own reasons are internal
		"runtime failure": {errors.New("bad \xff path"), "internal"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := wsNode(t, domain.DefaultExecLimits(), func(context.Context, domain.ExecStreamOptions, io.Writer, io.Writer) (domain.ExecStreamResult, error) {
					return domain.ExecStreamResult{}, c.err
				})
				res, err := execClient(srv).ExecStreamBinary(context.Background(), "box", client.ExecStreamOptions{Cmd: []string{"x"}}, nil, nil)
				var execErr *client.ExecStreamError
				if !errors.As(err, &execErr) || execErr.Code != c.code || res.ExitCode != -1 {
					t.Errorf("%+v, %v; want code %s", res, err, c.code)
				}
			})
		})
	}
	t.Run("VM not running", func(t *testing.T) {
		n := newScopeNode(t, "", nil)
		n.addVM(t, "off", "x", false)
		_, err := client.New(n.srv.URL).ExecStreamBinary(context.Background(), "off", client.ExecStreamOptions{Cmd: []string{"x"}}, nil, nil)
		var execErr *client.ExecStreamError
		if !errors.As(err, &execErr) || execErr.Code != client.ExecCodeFailedPrecondition {
			t.Errorf("err = %v", err)
		}
	})
}

// The command runs on when its output is over the cap, and the rest is dropped.
func TestExecOutputTruncated(t *testing.T) {
	for name, c := range map[string]struct{ requested, want int64 }{"default": {0, 1000}, "lowered": {100, 100}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				limits := domain.DefaultExecLimits()
				limits.MaxOutputBytes = 1000
				wrote := 0
				srv := wsNode(t, limits, func(_ context.Context, _ domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
					for range 100 {
						n, _ := stdout.Write(allBytes(40))
						m, _ := stderr.Write(allBytes(30))
						wrote += n + m
					}
					return domain.ExecStreamResult{}, nil
				})
				var stdout, stderr bytes.Buffer
				res, err := execClient(srv).ExecStreamBinary(context.Background(), "box",
					client.ExecStreamOptions{Cmd: []string{"x"}, MaxOutputBytes: c.requested}, &stdout, &stderr)
				if err != nil || !res.Truncated || res.ExitCode != 0 || res.Success() {
					t.Errorf("result %+v, %v", res, err)
				}
				if n := int64(stdout.Len() + stderr.Len()); n != c.want || wrote != 7000 {
					t.Errorf("%d bytes arrived of %d written, want %d of 7000", n, wrote, c.want)
				}
			})
		})
	}
}

// A timeout is reported even to a caller that reads nothing until then.
func TestExecTimeout(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		t.Run(map[bool]string{false: "reading", true: "stalled"}[stalled], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := wsNode(t, domain.DefaultExecLimits(), func(ctx context.Context, opts domain.ExecStreamOptions, stdout, _ io.Writer) (domain.ExecStreamResult, error) {
					ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
					defer cancel()
					for stalled && ctx.Err() == nil {
						stdout.Write(allBytes(32 << 10)) //nolint:errcheck
					}
					<-ctx.Done()
					return domain.ExecStreamResult{ExitCode: -1, TimedOut: true}, nil
				})
				ws, _ := dialExec(t, srv, "box", nil)
				sendRaw(t, ws, startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}, TimeoutSec: 2, StdinEof: true}))
				if stalled {
					time.Sleep(8 * time.Second)
				}
				r := receive(t, ws)
				if !r.exit.GetTimedOut() || r.exit.GetTruncated() != stalled {
					t.Errorf("exit %v, error %v", r.exit, r.err)
				}
			})
		})
	}
}

// A cancel wins over a command that ends with exit code 0 meanwhile.
func TestExecCancelBeatsSuccess(t *testing.T) {
	finishes := func(ctx context.Context, _ domain.ExecStreamOptions, stdout, _ io.Writer) (domain.ExecStreamResult, error) {
		io.WriteString(stdout, "started") //nolint:errcheck
		<-ctx.Done()
		return domain.ExecStreamResult{ExitCode: 0}, nil
	}
	t.Run("server", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ws, _ := dialExec(t, wsNode(t, domain.DefaultExecLimits(), finishes), "box", nil)
			sendRaw(t, ws, startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}}), cancelMsg(t))
			if r := receive(t, ws); r.exit.GetExitCode() != -1 {
				t.Errorf("exit %v, error %v", r.exit, r.err)
			}
		})
	})
	t.Run("client", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			res, err := execClient(wsNode(t, domain.DefaultExecLimits(), finishes)).ExecStreamBinary(ctx, "box",
				client.ExecStreamOptions{Cmd: []string{"x"}}, cancelWriter(cancel), nil)
			if !errors.Is(err, context.Canceled) || res.Success() {
				t.Errorf("%+v, %v", res, err)
			}
		})
	})
}

type cancelWriter context.CancelFunc

func (c cancelWriter) Write(p []byte) (int, error) { c(); return len(p), nil }

// A caller that goes away kills the command, also while the command takes no
// stdin and so nothing more is read from the connection.
func TestExecDisconnectKills(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		t.Run(map[bool]string{false: "idle", true: "stdin stalled"}[stalled], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				killed := make(chan struct{})
				srv := wsNode(t, domain.DefaultExecLimits(), func(ctx context.Context, _ domain.ExecStreamOptions, _, _ io.Writer) (domain.ExecStreamResult, error) {
					<-ctx.Done()
					close(killed)
					return domain.ExecStreamResult{}, ctx.Err()
				})
				ws, _ := dialExec(t, srv, "box", nil)
				sendRaw(t, ws, startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}}))
				if stalled { // the second one fills the queue
					sendRaw(t, ws, stdinMsg(t, make([]byte, 1<<20)), stdinMsg(t, make([]byte, 1<<20)))
				}
				synctest.Wait()
				ws.NetConn().Close() //nolint:errcheck
				select {
				case <-killed:
				case <-time.After(time.Minute):
					t.Fatal("the command still runs")
				}
			})
		})
	}
}

// A browser may only connect from a page of the host it calls, whichever node
// has the VM; other clients send no Origin.
func TestExecStreamOrigin(t *testing.T) {
	ok := func(context.Context, domain.ExecStreamOptions, io.Writer, io.Writer) (domain.ExecStreamResult, error) {
		return domain.ExecStreamResult{}, nil
	}
	host := wsNode(t, domain.DefaultExecLimits(), ok)
	front := execNodeOn(t, false, fixedPeer{host}, newMockRuntime(), false, domain.DefaultExecLimits())
	for name, srv := range map[string]*httptest.Server{"local": host, "forwarded": front} {
		for origin, want := range map[string]int{
			"": http.StatusSwitchingProtocols, "http://nexus.example": http.StatusSwitchingProtocols, "http://NEXUS.example": http.StatusSwitchingProtocols,
			"https://evil.example": http.StatusForbidden, "http://nexus.example:81": http.StatusForbidden, "null": http.StatusForbidden,
			"http://nexus.example.evil.example": http.StatusForbidden,
		} {
			hdr := http.Header{"Host": {"nexus.example"}}
			if origin != "" {
				hdr.Set("Origin", origin)
			}
			ws, code := dialExec(t, srv, "box", hdr)
			if code != want {
				t.Errorf("%s, Origin %q: %d, want %d", name, origin, code, want)
			}
			if ws != nil {
				sendRaw(t, ws, startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"x"}}))
				if r := receive(t, ws); r.exit == nil {
					t.Errorf("%s, Origin %q: %v", name, origin, r.err)
				}
			}
		}
	}
}

// Only vm:exec for this VM opens the stream; anyone else is refused before the
// upgrade, on the VM's node and when forwarding.
func TestExecStreamScope(t *testing.T) {
	t.Parallel()
	for _, forwarded := range []bool{false, true} {
		var front, host *scopeNode
		if forwarded {
			host = newScopeNode(t, "", nil)
			front = newScopeNode(t, scopePolicy, peerAt(host))
		} else {
			host = newScopeNode(t, scopePolicy, nil)
			front = host
		}
		host.addVM(t, "inside", "someone", true, "agent")
		host.addVM(t, "outside", "someone", true, "web")
		for _, c := range []struct {
			as, vm string
			want   int
		}{
			{"tagged", "inside", http.StatusSwitchingProtocols},
			{"tagged", "outside", http.StatusForbidden},
			{"owning", "inside", http.StatusForbidden},
			{"reader", "inside", http.StatusForbidden},
			{"unscoped", "outside", http.StatusSwitchingProtocols},
		} {
			hdr := http.Header{"Authorization": {"Bearer " + auth.KeyPrefix + c.as}}
			if _, code := dialExec(t, front.srv, c.vm, hdr); code != c.want {
				t.Errorf("forwarded %v, %s on %s: %d, want %d", forwarded, c.as, c.vm, code, c.want)
			}
		}
		_, err := client.New(front.srv.URL, client.WithBearerToken(auth.KeyPrefix+"reader")).
			ExecStreamBinary(context.Background(), "inside", client.ExecStreamOptions{Cmd: []string{"x"}}, nil, nil)
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
			t.Errorf("client as reader: %v", err)
		}
	}
}
