// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
)

const (
	// execStdinChunk is the most stdin sent in one message.
	execStdinChunk = 32 << 10
	// execMaxServerMessage bounds a message from the daemon, which sends far
	// smaller ones.
	execMaxServerMessage = 16 << 20
	// execCancelGrace is how long the daemon gets to confirm a cancel before
	// the connection is closed, which kills the command too.
	execCancelGrace = 5 * time.Second
	// execCloseGrace is how long the daemon gets to close the connection after
	// the result.
	execCloseGrace = 5 * time.Second
)

// ExecStreamOptions is one command for ExecStreamBinary.
type ExecStreamOptions struct {
	Cmd []string
	// Cwd is the absolute working directory; empty uses the default.
	Cwd string
	// Env is set on top of the environment the command has anyway.
	Env map[string]string
	// Stdin is sent until EOF; nil: the command gets none. A Read that is
	// blocked when the command ends is not interrupted: end it by closing the
	// reader.
	Stdin io.Reader
	// Timeout kills the command; 0: none. It is rounded up to whole seconds.
	Timeout time.Duration
	// MaxOutputBytes caps stdout and stderr together; 0 is the daemon's limit,
	// which it can't exceed.
	MaxOutputBytes int64
}

// ExecStreamResult is how a command ended.
type ExecStreamResult struct {
	ExitCode  int
	TimedOut  bool // the timeout passed and the command was killed
	Truncated bool // output beyond the limit was dropped
}

// Success reports whether the command completed with exit code 0 and all of
// its output arrived. The output of any other result is not a complete
// artifact; it is only good for explaining the failure.
func (r ExecStreamResult) Success() bool {
	return r.ExitCode == 0 && !r.TimedOut && !r.Truncated
}

// The codes of an ExecStreamError.
const (
	ExecCodeInvalidArgument    = "invalid_argument"
	ExecCodeNotFound           = "not_found"
	ExecCodeFailedPrecondition = "failed_precondition"
	ExecCodeInputLimitExceeded = "input_limit_exceeded"
	ExecCodeMessageTooLarge    = "message_too_large"
	ExecCodeProtocolError      = "protocol_error"
	ExecCodeInternal           = "internal"
)

// ExecStreamError is the daemon's reason for rejecting or ending a stream.
type ExecStreamError struct {
	Code    string // one of the ExecCode constants
	Message string
}

func (e *ExecStreamError) Error() string {
	if e.Message == "" {
		return "exec: " + e.Code
	}
	return "exec: " + e.Code + ": " + e.Message
}

func execStreamError(e *nexusv1.ExecStreamError) *ExecStreamError {
	out := &ExecStreamError{Code: e.GetCode(), Message: e.GetMessage()}
	switch out.Code {
	case ExecCodeInvalidArgument, ExecCodeNotFound, ExecCodeFailedPrecondition, ExecCodeInputLimitExceeded,
		ExecCodeMessageTooLarge, ExecCodeProtocolError, ExecCodeInternal:
	default:
		out.Code = ExecCodeInternal
	}
	return out
}

// ExecStreamBinary runs a command in a VM over a WebSocket, with stdin and with
// output of any bytes. stdout and stderr get the output as it arrives; nil
// drops it.
//
// A command that ended has a nil error, whatever its exit code: use
// ExecStreamResult.Success before relying on the output. With an error the exit
// code is -1. Cancelling ctx kills the command and returns ctx's error, also
// when the command completed meanwhile. The client's timeout bounds only the
// connection, not the command.
//
// The client's transport must be an *http.Transport, or wrap one with an
// Unwrap method.
func (c *Client) ExecStreamBinary(ctx context.Context, ref string, opts ExecStreamOptions, stdout, stderr io.Writer) (ExecStreamResult, error) {
	failed := ExecStreamResult{ExitCode: -1}
	seconds := math.Ceil(opts.Timeout.Seconds())
	if opts.Timeout < 0 || seconds > math.MaxInt32 {
		return failed, fmt.Errorf("invalid exec timeout %s", opts.Timeout)
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	ws, err := c.dialWebSocket(ctx, "/v1/vms/"+url.PathEscape(ref)+"/exec/stream")
	if err != nil {
		return failed, err
	}
	defer ws.Close() //nolint:errcheck // the result is known by then
	ws.SetReadLimit(execMaxServerMessage)

	s := &execSender{ws: ws}
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	defer s.end()

	// A failed send is not reported: reading then fails too, or has the reason.
	s.send(&nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_Start{Start: &nexusv1.ExecStreamStart{
		Cmd: opts.Cmd, Cwd: opts.Cwd, Env: opts.Env, TimeoutSec: int32(seconds),
		MaxOutputBytes: opts.MaxOutputBytes, StdinEof: opts.Stdin == nil,
	}}})
	if opts.Stdin != nil {
		go s.sendStdin(opts.Stdin)
	}

	res, err := receiveExec(ws, stdout, stderr)
	switch {
	case ctx.Err() != nil:
		return failed, ctx.Err()
	case s.stdinError() != nil:
		return failed, fmt.Errorf("read stdin: %w", s.stdinError())
	case err != nil:
		return failed, err
	}
	return res, nil
}

// receiveExec writes the output until the terminal message.
func receiveExec(ws *websocket.Conn, stdout, stderr io.Writer) (ExecStreamResult, error) {
	var none ExecStreamResult
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			return none, fmt.Errorf("exec stream ended without a result: %w", err)
		}
		if kind != websocket.BinaryMessage {
			return none, errors.New("exec stream: unexpected text message")
		}
		var msg nexusv1.ExecStreamServerMessage
		if err := proto.Unmarshal(data, &msg); err != nil {
			return none, fmt.Errorf("exec stream: %w", err)
		}
		switch p := msg.GetPayload().(type) {
		case *nexusv1.ExecStreamServerMessage_Stdout:
			_, err = stdout.Write(p.Stdout)
		case *nexusv1.ExecStreamServerMessage_Stderr:
			_, err = stderr.Write(p.Stderr)
		case *nexusv1.ExecStreamServerMessage_Exit:
			// Nothing may follow; the daemon closes the connection right away.
			ws.SetReadDeadline(time.Now().Add(execCloseGrace)) //nolint:errcheck // then reading fails, too
			if _, _, err := ws.ReadMessage(); err == nil {
				return none, errors.New("exec stream: a message follows the result")
			}
			return ExecStreamResult{ExitCode: int(p.Exit.GetExitCode()), TimedOut: p.Exit.GetTimedOut(), Truncated: p.Exit.GetTruncated()}, nil
		case *nexusv1.ExecStreamServerMessage_Error:
			return none, execStreamError(p.Error)
		default:
			return none, errors.New("exec stream: message without a known payload")
		}
		if err != nil {
			return none, fmt.Errorf("write exec output: %w", err)
		}
	}
}

// execSender sends the caller's messages in the order the contract asks for.
type execSender struct {
	ws *websocket.Conn

	mu   sync.Mutex // held while sending
	last bool       // nothing more may be sent

	errMu    sync.Mutex
	stdinErr error
}

// send reports whether more may be sent.
func (s *execSender) send(msg *nexusv1.ExecStreamClientMessage) bool {
	data, err := proto.Marshal(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last {
		return false
	}
	if err != nil { // such as a cmd that is not UTF-8
		s.last = true
		s.ws.Close() //nolint:errcheck // makes reading fail
		return false
	}
	_, s.last = msg.GetPayload().(*nexusv1.ExecStreamClientMessage_Cancel)
	return s.ws.WriteMessage(websocket.BinaryMessage, data) == nil && !s.last
}

// cancel tells the daemon to kill the command. The connection is closed when
// that can't be sent, as while the command takes no stdin, or isn't answered.
func (s *execSender) cancel() {
	time.AfterFunc(execCancelGrace, func() { s.ws.Close() }) //nolint:errcheck // makes reading fail
	s.send(&nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_Cancel{Cancel: true}})
}

// end closes the connection, which also ends a send that is under way.
func (s *execSender) end() {
	s.ws.Close() //nolint:errcheck // the result is known by then
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = true
}

func (s *execSender) stdinError() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.stdinErr
}

func (s *execSender) sendStdin(stdin io.Reader) {
	buf := make([]byte, execStdinChunk)
	for {
		n, err := stdin.Read(buf)
		if n > 0 && !s.send(&nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_Stdin{Stdin: buf[:n]}}) {
			return
		}
		if errors.Is(err, io.EOF) {
			s.send(&nexusv1.ExecStreamClientMessage{Payload: &nexusv1.ExecStreamClientMessage_StdinEof{StdinEof: true}})
			return
		}
		if err != nil {
			// The command must not take cut-off input for complete input.
			s.errMu.Lock()
			s.stdinErr = err
			s.errMu.Unlock()
			s.cancel()
			return
		}
	}
}

// dialWebSocket opens a WebSocket with the client's token, TLS and dial
// settings. A refusal is an *APIError.
func (c *Client) dialWebSocket(ctx context.Context, path string) (*websocket.Conn, error) {
	rt := c.http.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	for {
		u, ok := rt.(interface{ Unwrap() http.RoundTripper })
		if !ok {
			break
		}
		rt = u.Unwrap()
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("a WebSocket needs an *http.Transport, not %T", rt)
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: c.http.Timeout, Proxy: t.Proxy,
		NetDialContext: t.DialContext, NetDialTLSContext: t.DialTLSContext,
	}
	if t.TLSClientConfig != nil {
		dialer.TLSClientConfig = t.TLSClientConfig.Clone()
		dialer.TLSClientConfig.NextProtos = []string{"http/1.1"} // no upgrade in HTTP/2
	}
	header := http.Header{}
	if c.bearerToken != "" {
		header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	ws, resp, err := dialer.DialContext(ctx, "ws"+strings.TrimPrefix(c.base, "http")+path, header)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, websocket.ErrBadHandshake) && resp != nil {
			defer resp.Body.Close()
			if apiErr := handleResponse(resp, http.StatusSwitchingProtocols); apiErr != nil {
				return nil, apiErr
			}
		}
		return nil, fmt.Errorf("open WebSocket: %w", err)
	}
	return ws, nil
}
