// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"github.com/danielgtaylor/huma/v2"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// GET /v1/vms/{id}/exec/stream: one command over a WebSocket, with raw bytes in
// both directions. The contract is "Exec stream" in Proto's nexus/v1/vm_api.proto.

// The codes of ExecStreamError.
const (
	execInvalidArgument    = "invalid_argument"
	execNotFound           = "not_found"
	execFailedPrecondition = "failed_precondition"
	execInputLimitExceeded = "input_limit_exceeded"
	execMessageTooLarge    = "message_too_large"
	execProtocolError      = "protocol_error"
	execInternal           = "internal"
)

const (
	// execStartTimeout is how long a connection may stay open without a start.
	execStartTimeout = 30 * time.Second
	// execPingInterval is how often an idle connection is written to. While a
	// command does not take its stdin nothing is read, and only a failed write
	// shows that the caller is gone.
	execPingInterval = 10 * time.Second
	// execSendTimeout is how long the caller may take to accept what is left to
	// send once the command is over.
	execSendTimeout = 10 * time.Second
	// execCloseTimeout is how long the caller may take to close the connection
	// after the terminal message. Closing first could reset the connection and
	// lose that message, when the caller is still sending.
	execCloseTimeout = 5 * time.Second
	// execOutputGrace is how long after its timeout a command's output may still
	// wait for a slow caller; then it is dropped, so that the timeout holds.
	execOutputGrace = 5 * time.Second

	// execOutputChunk is the most output in one message, and execOutputQueue how
	// many messages wait for the caller before the command is held up.
	execOutputChunk = 32 << 10
	execOutputQueue = 16
	// execMessageOverhead is more than what ExecStreamServerMessage adds to a
	// chunk of output.
	execMessageOverhead = 16
	// execStdinQueue is how many bytes of stdin wait for the command before no
	// more messages are read.
	execStdinQueue = 1 << 20
)

var (
	errExecDisconnected = errors.New("the caller disconnected")
	errExecCancelled    = errors.New("the caller cancelled the command")
	errExecViolation    = errors.New("the stream was rejected")
)

var execUpgrader = websocket.Upgrader{CheckOrigin: sameOrigin}

// sameOrigin reports whether r may open a stream that runs commands: a browser
// only from a page of this host, and any client that sends no Origin, as only
// browsers have to.
func sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) > 1 {
		return false
	}
	u, err := url.Parse(origins[0])
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func refuseOrigin(w http.ResponseWriter) {
	writeForwardError(w, http.StatusForbidden, "forbidden", "commands can't be run from a page of another origin")
}

// writeDomainError answers with err's status, as the other routes do.
func writeDomainError(w http.ResponseWriter, err error) {
	status, mapped := http.StatusInternalServerError, mapDomainError(err)
	var se huma.StatusError
	if errors.As(mapped, &se) {
		status = se.GetStatus()
	}
	writeForwardError(w, status, http.StatusText(status), mapped.Error())
}

func handleExecStreamWS(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			refuseOrigin(w)
			return
		}
		id := r.PathValue("id")
		// A missing VM is reported in the stream, which has a code for it.
		if err := svc.CheckExec(r.Context(), id); err != nil && !errors.Is(err, domain.ErrNotFound) {
			writeDomainError(w, domain.ExecTokenError(r.Context(), err))
			return
		}
		limits, err := svc.ExecLimits(r.Context())
		if err != nil {
			writeDomainError(w, domain.ExecTokenError(r.Context(), err))
			return
		}
		ws, err := execUpgrader.Upgrade(w, r, nil) // answers a failure itself
		if err != nil {
			log.Debug("exec stream upgrade", "err", err)
			return
		}
		defer ws.Close() //nolint:errcheck // nothing left to report it to

		ctx, cancel := context.WithCancelCause(r.Context())
		defer cancel(nil)
		s := &execSession{
			ws: ws, limits: limits, ctx: ctx, cancel: cancel,
			out: make(chan []byte, execOutputQueue), abandon: make(chan struct{}),
		}
		s.serve(svc, id)
	}
}

// execFailure is what an ExecStreamError says.
type execFailure struct{ code, message string }

// execSession is one exec stream. One goroutine reads from the connection and
// one writes to it, while serve runs the command.
type execSession struct {
	ws     *websocket.Conn
	limits domain.ExecLimits
	// ctx ends when the command must be killed; its cause says why.
	ctx    context.Context
	cancel context.CancelCauseFunc
	stdin  *execStdin
	out    chan []byte
	// abandon is closed when output may no longer wait for the caller.
	abandon chan struct{}

	mu        sync.Mutex
	violation *execFailure
	dropped   bool // output was dropped after abandon
}

func (s *execSession) serve(svc *app.VMService, id string) {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		s.send()
	}()

	start, failure, err := s.readStart()
	if err != nil { // disconnected
		close(s.out)
		<-sent
		return
	}
	readDone := make(chan struct{})
	if failure != nil {
		go func() {
			defer close(readDone)
			s.discardInput()
		}()
		s.finish(execErrorMessage(*failure), sent, readDone)
		return
	}

	opts := domain.ExecStreamOptions{
		Cmd: start.GetCmd(), Cwd: start.GetCwd(), Env: start.GetEnv(),
		Timeout:        time.Duration(start.GetTimeoutSec()) * time.Second,
		MaxOutputBytes: start.GetMaxOutputBytes(),
	}
	s.stdin = newExecStdin(execStdinQueue)
	if !start.GetStdinEof() {
		opts.Stdin = s.stdin
	}
	go func() {
		defer close(readDone)
		s.readInput(execInput{eof: start.GetStdinEof()})
	}()
	if opts.Timeout > 0 {
		t := time.AfterFunc(opts.Timeout+execOutputGrace, func() { close(s.abandon) })
		defer t.Stop()
	}

	res, err := svc.ExecStreamVMWithOptions(s.ctx, id, opts,
		s.output(func(p []byte) *nexusv1.ExecStreamServerMessage {
			return &nexusv1.ExecStreamServerMessage{Payload: &nexusv1.ExecStreamServerMessage_Stdout{Stdout: p}}
		}),
		s.output(func(p []byte) *nexusv1.ExecStreamServerMessage {
			return &nexusv1.ExecStreamServerMessage{Payload: &nexusv1.ExecStreamServerMessage_Stderr{Stderr: p}}
		}))
	s.stdin.close()
	s.finish(s.outcome(res, err), sent, readDone)
}

// outcome returns the terminal message, nil when nobody is there to read it.
// What the caller did wins over how the command ended meanwhile.
func (s *execSession) outcome(res domain.ExecStreamResult, err error) *nexusv1.ExecStreamServerMessage {
	s.mu.Lock()
	violation, dropped := s.violation, s.dropped
	s.mu.Unlock()
	exit := &nexusv1.ExecStreamExit{ExitCode: int32(res.ExitCode), TimedOut: res.TimedOut, Truncated: res.Truncated || dropped} //nolint:gosec // exit codes fit
	switch cause := context.Cause(s.ctx); {
	case errors.Is(cause, domain.ErrExecTokenInvalid):
		return execErrorMessage(execFailureOf(domain.ErrExecTokenInvalid))
	case violation != nil:
		return execErrorMessage(*violation)
	case errors.Is(cause, errExecDisconnected):
		return nil
	case errors.Is(cause, errExecCancelled):
		exit.ExitCode, exit.TimedOut = -1, false // never a success
	case err != nil:
		return execErrorMessage(execFailureOf(err))
	}
	return &nexusv1.ExecStreamServerMessage{Payload: &nexusv1.ExecStreamServerMessage_Exit{Exit: exit}}
}

func execFailureOf(err error) execFailure {
	if errors.Is(err, domain.ErrExecInputLimitExceeded) {
		return execFailure{execInputLimitExceeded, domain.ErrExecInputLimitExceeded.Error()}
	}
	message := mapDomainError(err).Error()
	switch {
	case errors.Is(err, domain.ErrExecFailed): // whatever the runtime's reason was
		return execFailure{execInternal, message}
	case errors.Is(err, domain.ErrValidation):
		return execFailure{execInvalidArgument, message}
	case errors.Is(err, domain.ErrNotFound):
		return execFailure{execNotFound, message}
	case errors.Is(err, domain.ErrInvalidState), errors.Is(err, domain.ErrExecTokenInvalid):
		return execFailure{execFailedPrecondition, message}
	}
	return execFailure{execInternal, message}
}

func execErrorMessage(f execFailure) *nexusv1.ExecStreamServerMessage {
	return &nexusv1.ExecStreamServerMessage{Payload: &nexusv1.ExecStreamServerMessage_Error{
		// A Proto string must be UTF-8, which an error quoting a path may not be.
		Error: &nexusv1.ExecStreamError{Code: f.code, Message: strings.ToValidUTF8(f.message, "\uFFFD")},
	}}
}

// finish sends the terminal message and ends the connection. No output may
// follow.
func (s *execSession) finish(terminal *nexusv1.ExecStreamServerMessage, sent, readDone <-chan struct{}) {
	timer := time.AfterFunc(execSendTimeout, func() { s.ws.Close() }) //nolint:errcheck // unblocks both goroutines
	if terminal != nil {
		if data, err := proto.Marshal(terminal); err != nil {
			log.Error("encode exec stream result", "err", err)
		} else {
			s.out <- data // send never stops before out is closed
		}
	}
	close(s.out)
	<-sent
	timer.Stop()
	if terminal == nil {
		s.ws.Close() //nolint:errcheck // the caller is gone
		<-readDone
		return
	}
	s.ws.WriteControl(websocket.CloseMessage, //nolint:errcheck // the caller may be gone
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	s.ws.SetReadDeadline(time.Now().Add(execCloseTimeout)) //nolint:errcheck // then reading fails, too
	<-readDone
}

// send writes everything that goes to the caller until out is closed. Writes
// have no deadline: a slow caller holds the command up instead.
func (s *execSession) send() {
	ping := time.NewTicker(execPingInterval)
	defer ping.Stop()
	broken := false
	for {
		var err error
		select {
		case data, ok := <-s.out:
			if !ok {
				return
			}
			if broken {
				continue
			}
			err = s.ws.WriteMessage(websocket.BinaryMessage, data)
		case <-ping.C:
			if broken {
				continue
			}
			err = s.ws.WriteControl(websocket.PingMessage, nil, time.Time{})
		}
		if err != nil {
			broken = true
			s.cancel(errExecDisconnected)
		}
	}
}

// output returns a writer that sends what it gets as messages. Once the command
// is being killed it accepts and drops everything, so that nothing waits.
func (s *execSession) output(wrap func([]byte) *nexusv1.ExecStreamServerMessage) io.Writer {
	chunk := int(max(1, min(execOutputChunk, s.limits.MaxMessageBytes-execMessageOverhead)))
	return writerFunc(func(p []byte) (int, error) {
		for rest := p; len(rest) > 0; {
			n := min(chunk, len(rest))
			data, err := proto.Marshal(wrap(rest[:n])) // copies
			if err != nil {
				return 0, err
			}
			select {
			case s.out <- data:
			case <-s.ctx.Done():
				return len(p), nil
			case <-s.abandon:
				s.mu.Lock()
				s.dropped = true
				s.mu.Unlock()
				return len(p), nil
			}
			rest = rest[n:]
		}
		return len(p), nil
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// read returns the next message. A failure is one to answer the caller with; an
// error means that the connection ended.
//
// The size limit is not websocket.Conn's: that one closes the connection before
// the caller can be told.
func (s *execSession) read() (*nexusv1.ExecStreamClientMessage, *execFailure, error) {
	kind, r, err := s.ws.NextReader()
	if err != nil {
		return nil, nil, err
	}
	if kind != websocket.BinaryMessage {
		return nil, &execFailure{execProtocolError, "messages must be binary"}, nil
	}
	limit := min(s.limits.MaxMessageBytes, math.MaxInt64-1)
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > limit {
		return nil, &execFailure{execMessageTooLarge, "a message is larger than max_message_bytes"}, nil
	}
	msg := &nexusv1.ExecStreamClientMessage{}
	if err := proto.Unmarshal(data, msg); err != nil {
		return nil, &execFailure{execProtocolError, "a message is not an ExecStreamClientMessage"}, nil
	}
	return msg, nil, nil
}

func (s *execSession) readStart() (*nexusv1.ExecStreamStart, *execFailure, error) {
	s.ws.SetReadDeadline(time.Now().Add(execStartTimeout)) //nolint:errcheck // then reading fails, too
	// The exec token may end before the start arrives.
	stop := context.AfterFunc(s.ctx, func() { s.ws.SetReadDeadline(time.Now()) }) //nolint:errcheck // as above
	defer stop()
	msg, failure, err := s.read()
	if errors.Is(context.Cause(s.ctx), domain.ErrExecTokenInvalid) {
		f := execFailureOf(domain.ErrExecTokenInvalid)
		return nil, &f, nil
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return nil, &execFailure{execProtocolError, "no start message arrived in time"}, nil
	}
	if failure != nil || err != nil {
		return nil, failure, err
	}
	s.ws.SetReadDeadline(time.Time{}) //nolint:errcheck // as above
	if msg.GetStart() == nil {
		return nil, &execFailure{execProtocolError, "the first message must be start"}, nil
	}
	return msg.GetStart(), nil, nil
}

// readInput takes the caller's messages after start until the connection ends.
func (s *execSession) readInput(in execInput) {
	left := s.limits.MaxInputBytes
	for {
		msg, failure, err := s.read()
		if err != nil {
			s.cancel(errExecDisconnected)
			return
		}
		if failure == nil {
			if violation := in.next(msg); violation != "" {
				failure = &execFailure{execProtocolError, violation}
			}
		}
		if failure == nil {
			// Counted on arrival, so that a command that takes no stdin does
			// not hide it.
			if left -= int64(len(msg.GetStdin())); left < 0 {
				failure = &execFailure{execInputLimitExceeded, domain.ErrExecInputLimitExceeded.Error()}
			}
		}
		switch {
		case failure != nil:
			s.mu.Lock()
			s.violation = failure
			s.mu.Unlock()
			s.cancel(errExecViolation)
			s.stdin.close()
			s.discardInput()
			return
		case in.cancelled:
			s.cancel(errExecCancelled)
			s.stdin.close()
		case in.eof:
			s.stdin.end()
		default:
			s.stdin.push(msg.GetStdin())
		}
	}
}

// discardInput reads until the connection ends, so that the terminal message
// is not lost to a caller that is still sending.
func (s *execSession) discardInput() {
	for {
		if _, _, err := s.ws.NextReader(); err != nil {
			s.cancel(errExecDisconnected)
			return
		}
	}
}

// execInput checks the order of the caller's messages after start.
type execInput struct{ eof, cancelled bool }

// next takes the next message and returns what is wrong with it, if anything.
func (in *execInput) next(msg *nexusv1.ExecStreamClientMessage) string {
	if in.cancelled {
		return "no message may follow cancel"
	}
	switch p := msg.GetPayload().(type) {
	case *nexusv1.ExecStreamClientMessage_Start:
		return "start must be sent only once"
	case *nexusv1.ExecStreamClientMessage_Stdin:
		if in.eof {
			return "no stdin may follow stdin_eof"
		}
	case *nexusv1.ExecStreamClientMessage_StdinEof:
		if !p.StdinEof {
			return "stdin_eof must be true"
		}
		if in.eof {
			return "stdin_eof must be sent only once"
		}
		in.eof = true
	case *nexusv1.ExecStreamClientMessage_Cancel:
		if !p.Cancel {
			return "cancel must be true"
		}
		in.cancelled = true
	default:
		return "a message has no payload"
	}
	return ""
}

// execStdin is a command's stdin: a queue bounded in bytes between the
// connection and the command.
type execStdin struct {
	mu     sync.Mutex
	cond   sync.Cond
	limit  int
	queued int
	chunks [][]byte
	eof    bool // nothing more is pushed
	closed bool // nothing more is read
}

func newExecStdin(limit int) *execStdin {
	q := &execStdin{limit: limit}
	q.cond.L = &q.mu
	return q
}

// push queues p, waiting while the queue is full. A larger p than the limit is
// taken when the queue is empty. After close it drops p.
func (q *execStdin) push(p []byte) {
	if len(p) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed && q.queued > 0 && q.queued+len(p) > q.limit {
		q.cond.Wait()
	}
	if q.closed {
		return
	}
	q.chunks = append(q.chunks, p)
	q.queued += len(p)
	q.cond.Broadcast()
}

// end makes Read return EOF once the queue is empty.
func (q *execStdin) end() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.eof = true
	q.cond.Broadcast()
}

// close drops the queue and fails Read, which must not look like a complete
// input to the command.
func (q *execStdin) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed, q.chunks, q.queued = true, nil, 0
	q.cond.Broadcast()
}

func (q *execStdin) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed && !q.eof && len(q.chunks) == 0 {
		q.cond.Wait()
	}
	if q.closed {
		return 0, io.ErrClosedPipe
	}
	if len(q.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, q.chunks[0])
	q.queued -= n
	if q.chunks[0] = q.chunks[0][n:]; len(q.chunks[0]) == 0 {
		q.chunks = q.chunks[1:]
	}
	q.cond.Broadcast()
	return n, nil
}
