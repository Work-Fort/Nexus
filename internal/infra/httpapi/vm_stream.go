// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/eventwire"
	"github.com/Work-Fort/Nexus/internal/infra/vmlog"
)

const (
	defaultLogTail = 200
	maxLogTail     = 10000
	// maxLogFollowRead bounds one read of new log output while following.
	maxLogFollowRead = 1 << 20
)

// Tunables, shortened by tests.
var (
	logFollowPoll       = 250 * time.Millisecond
	sseKeepalive        = 15 * time.Second
	peerEventRetryFirst = time.Second
	peerEventRetryMax   = 30 * time.Second
)

// VMPeerEventStreamer is an optional extension of VMPeerResolver that opens a
// peer's GET /v1/vms/events stream, marked as forwarded so the peer does not
// fan in again.
type VMPeerEventStreamer interface {
	StreamPeerEvents(ctx context.Context, peer, rawQuery string) (io.ReadCloser, error)
}

type heartbeatResponse struct {
	ID           string `json:"id" doc:"VM ID"`
	LastActivity string `json:"last_activity" doc:"Recorded activity time (RFC 3339)"`
}

type HeartbeatOutput struct {
	Body heartbeatResponse
}

func registerVMActivityRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "heartbeat-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/heartbeat",
		Summary:     "Record activity on a running VM",
		Description: "Resets the VM's idle timer. The max duration still applies. 409 if the VM is not running.",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *VMPathInput) (*HeartbeatOutput, error) {
		vm, ts, err := svc.HeartbeatVM(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &HeartbeatOutput{Body: heartbeatResponse{ID: vm.ID, LastActivity: ts.UTC().Format(time.RFC3339Nano)}}, nil
	})
}

// httpStatusForError maps a domain error to an HTTP status for raw handlers.
func httpStatusForError(err error) int {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, domain.ErrInvalidState):
		return http.StatusConflict
	case errors.Is(err, domain.ErrValidation):
		return http.StatusBadRequest
	case errors.Is(err, domain.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, domain.ErrUnavailable), errors.Is(err, domain.ErrInsufficientCapacity):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func writeProblem(w http.ResponseWriter, status int, detail string) {
	writeForwardError(w, status, http.StatusText(status), detail)
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// clearWriteDeadline lets a response outlive the server's write timeout.
func clearWriteDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

// withoutWriteDeadline is huma middleware for SSE operations that may stay
// silent for any length of time. Besides the server's write timeout, huma's
// sse package sets a deadline with every event and leaves it armed; on HTTP/2
// an expired deadline resets the stream even when nothing is being written.
func withoutWriteDeadline(ctx huma.Context, next func(huma.Context)) {
	_, w := humago.Unwrap(ctx)
	clearWriteDeadline(w)
	next(noDeadlineContext{ctx})
}

type humaContext huma.Context

// noDeadlineContext hands out a body writer that ignores write deadlines.
type noDeadlineContext struct{ humaContext }

func (c noDeadlineContext) Unwrap() huma.Context { return c.humaContext }

func (c noDeadlineContext) BodyWriter() io.Writer {
	_, w := humago.Unwrap(c.humaContext)
	return noDeadlineWriter{w}
}

type noDeadlineWriter struct{ http.ResponseWriter }

func (noDeadlineWriter) SetWriteDeadline(time.Time) error { return nil }

// Unwrap exposes the underlying writer's Flusher.
func (w noDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// eventStream writes server-sent events and flushes each one.
type eventStream struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

// startEventStream sends SSE headers. The stream outlives the server's write
// timeout, so its write deadline is cleared.
func startEventStream(w http.ResponseWriter) (*eventStream, bool) {
	rc := http.NewResponseController(w)
	clearWriteDeadline(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		log.Debug("event stream: flush unsupported", "err", err)
		return nil, false
	}
	return &eventStream{w: w, rc: rc}, true
}

// event writes one event. data may hold any bytes: CR and LF split it into
// several data fields, which a client joins back with LF.
func (s *eventStream) event(name string, data []byte) error {
	return s.eventWithID("", name, data)
}

// eventWithID writes one event with an SSE id, if id is not empty.
func (s *eventStream) eventWithID(id, name string, data []byte) error {
	var b bytes.Buffer
	if id != "" {
		b.WriteString("id: ")
		b.WriteString(id)
		b.WriteByte('\n')
	}
	if name != "" {
		b.WriteString("event: ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	for _, line := range bytes.Split(data, []byte("\n")) {
		b.WriteString("data: ")
		b.Write(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	if _, err := s.w.Write(b.Bytes()); err != nil {
		return err
	}
	return s.rc.Flush()
}

func (s *eventStream) keepalive() error {
	if _, err := io.WriteString(s.w, ": keepalive\n\n"); err != nil {
		return err
	}
	return s.rc.Flush()
}

// HeaderLogNotCaptured is set on GET /v1/vms/{id}/logs responses, with the
// reason, when the output of the VM's last start is not being captured.
const HeaderLogNotCaptured = "X-Nexus-Log-Not-Captured"

// handleVMLogs serves GET /v1/vms/{id}/logs: the last ?tail= lines of the
// VM's main-process output as text/plain, or with ?follow=true as SSE "log"
// events, each a VmLogEvent in ProtoJSON with its offset as the SSE id,
// continuing with new output until the VM stops or is deleted or the client
// goes away. A follower resumes without a gap with ?offset= or Last-Event-ID:
// the stream then starts at that event instead of the tail.
//
// When the output of the VM's last start is not being captured, the response is
// 501 with the reason, so that it is not mistaken for a silent VM. If there is
// output from earlier starts, it is served with the reason in the
// HeaderLogNotCaptured response header.
func handleVMLogs(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n := defaultLogTail
		if raw := strings.TrimSpace(q.Get("tail")); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 {
				writeProblem(w, http.StatusBadRequest, "tail must be a non-negative integer")
				return
			}
			n = min(v, maxLogTail)
		}
		follow := truthy(q.Get("follow"))
		resume := int64(-1)
		if raw := strings.TrimSpace(q.Get("offset")); raw != "" || (follow && r.Header.Get("Last-Event-ID") != "") {
			if raw == "" {
				raw = strings.TrimSpace(r.Header.Get("Last-Event-ID"))
			}
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || v < 0 {
				writeProblem(w, http.StatusBadRequest, "offset must be a non-negative integer")
				return
			}
			resume = v
		}

		tail, err := svc.TailVMLog(r.Context(), r.PathValue("id"), n, 0)
		if err != nil {
			writeProblem(w, httpStatusForError(err), err.Error())
			return
		}
		if tail.NotCaptured != "" {
			w.Header().Set(HeaderLogNotCaptured, tail.NotCaptured)
			if tail.Empty {
				writeProblem(w, http.StatusNotImplemented, "the VM's output is not being captured: "+tail.NotCaptured)
				return
			}
		}
		if !follow {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			for _, line := range tail.Lines {
				io.WriteString(w, line+"\n") //nolint:errcheck
			}
			return
		}

		sse, ok := startEventStream(w)
		if !ok {
			return
		}
		lf := &logFollower{svc: svc, sse: sse, vm: tail.VM, offset: tail.Offset}
		if resume >= 0 {
			lf.offset = resume
		} else {
			for _, rec := range tail.Records {
				if lf.send(rec) != nil {
					return
				}
			}
		}
		lf.run(r.Context())
	}
}

// ticker is a time.Ticker, replaceable by tests.
type ticker interface {
	Chan() <-chan time.Time
	Stop()
}

type realTicker struct{ *time.Ticker }

func (t realTicker) Chan() <-chan time.Time { return t.C }

// newTicker makes the follower's tickers; tests use a fake clock.
var newTicker = func(d time.Duration) ticker { return realTicker{time.NewTicker(d)} }

// logFollower streams a VM's new log records as SSE events.
type logFollower struct {
	svc *app.VMService
	sse *eventStream
	vm  *domain.VM
	// offset is where the next read starts.
	offset int64
	// carry is a line not complete yet, read from carryAt.
	carry   []byte
	carryAt int64
}

// VMLogEventProto converts a log record of vmID to its Proto event.
func VMLogEventProto(vmID string, rec vmlog.Record) *nexusv1.VmLogEvent {
	ev := &nexusv1.VmLogEvent{
		VmId:    vmID,
		Line:    strings.ToValidUTF8(string(rec.Text), "\uFFFD"),
		Partial: rec.Partial,
		Stream:  rec.Stream,
		Offset:  rec.Offset,
	}
	if !rec.Time.IsZero() {
		ev.Time = timestamppb.New(rec.Time)
	}
	return ev
}

func (f *logFollower) send(rec vmlog.Record) error {
	data, err := wire.Marshal(VMLogEventProto(f.vm.ID, rec))
	if err != nil {
		return err
	}
	return f.sse.eventWithID(strconv.FormatInt(rec.Offset, 10), "log", data)
}

// emit sends what was appended since the last read. final sends a last line
// without a line break too.
func (f *logFollower) emit(final bool) error {
	data, next, err := f.svc.ReadVMLogFrom(f.vm.ID, f.offset, maxLogFollowRead)
	if err != nil {
		return err
	}
	start := next - int64(len(data))
	if start != f.offset {
		// Output before start is gone (rotated out of the backup, or the log
		// shrank): drop the line in progress and go on from start.
		f.carry = nil
	}
	f.offset = next
	if len(f.carry) == 0 {
		f.carryAt = start
	}
	buf := append(f.carry, data...)
	recs, rest := vmlog.Parse(buf, f.carryAt)
	for _, rec := range recs {
		if err := f.send(rec); err != nil {
			return err
		}
	}
	f.carryAt += int64(len(buf) - rest)
	f.carry = append([]byte(nil), buf[len(buf)-rest:]...)
	if len(f.carry) > 0 && (final || int64(len(f.carry)) >= app.MaxVMLogTailBytes) {
		rec := vmlog.ParseLine(f.carry, f.carryAt)
		rec.Partial = rec.Partial || !final
		if err := f.send(rec); err != nil {
			return err
		}
		f.carryAt += int64(len(f.carry))
		f.carry = nil
	}
	return nil
}

func (f *logFollower) run(ctx context.Context) {
	end := func(reason string) {
		f.emit(true)                       //nolint:errcheck
		f.sse.event("end", []byte(reason)) //nolint:errcheck
	}
	if f.vm.State != domain.VMStateRunning {
		end(string(f.vm.State))
		return
	}
	poll := newTicker(logFollowPoll)
	defer poll.Stop()
	keep := newTicker(sseKeepalive)
	defer keep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keep.Chan():
			if f.sse.keepalive() != nil {
				return
			}
		case <-poll.Chan():
			cur, err := f.svc.GetVM(ctx, f.vm.ID)
			if errors.Is(err, domain.ErrNotFound) {
				f.sse.event("end", []byte("deleted")) //nolint:errcheck
				return
			}
			if err == nil && f.svc.CheckLogs(ctx, cur) != nil {
				f.sse.event("end", []byte("forbidden")) //nolint:errcheck
				return
			}
			if err == nil && cur.State != domain.VMStateRunning {
				end(string(cur.State))
				return
			}
			if err := f.emit(false); err != nil {
				if ctx.Err() == nil {
					log.Debug("vm log follow ended", "vm", f.vm.ID, "err", err)
				}
				return
			}
		}
	}
}

type vmEventFilter struct {
	owner, vmID, nodeID string
}

func (f vmEventFilter) match(ev app.VMEvent) bool {
	return (f.owner == "" || ev.Owner == f.owner) &&
		(f.vmID == "" || ev.VMID == f.vmID || ev.VMName == f.vmID) &&
		(f.nodeID == "" || ev.NodeID == f.nodeID)
}

// handleVMEvents serves GET /v1/vms/events: VM lifecycle events (app.VMEvent*)
// as SSE, each named after its type with the JSON VMEvent as data.
// Optional filters: ?owner=, ?vm_id= (ID or name), ?node_id=. With a peer
// forwarder that can list and stream peers, a request that was not itself
// forwarded also relays every peer's events, so one subscription sees the
// whole cluster.
func handleVMEvents(svc *app.VMService, fwd VMPeerResolver) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		filter := vmEventFilter{
			owner:  strings.TrimSpace(q.Get("owner")),
			vmID:   strings.TrimSpace(q.Get("vm_id")),
			nodeID: strings.TrimSpace(q.Get("node_id")),
		}

		allVisible := svc.SecretAccess(r.Context()).All()

		local, unsubscribe := svc.SubscribeEvents()
		defer unsubscribe()

		sse, ok := startEventStream(w)
		if !ok {
			return
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		remote := make(chan peerEvent, 64)
		var wg sync.WaitGroup
		for _, peer := range eventFanInPeers(r, fwd, filter.nodeID) {
			wg.Add(1)
			go func(p string) {
				defer wg.Done()
				relayPeerEvents(ctx, fwd.(VMPeerEventStreamer), p, q.Encode(), remote)
			}(peer)
		}
		defer wg.Wait()
		defer cancel()

		keep := time.NewTicker(sseKeepalive)
		defer keep.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-keep.C:
				if sse.keepalive() != nil {
					return
				}
			case ev, ok := <-local:
				if !ok {
					return
				}
				if !filter.match(ev) {
					continue
				}
				data, err := wire.Marshal(VMEventProto(ev))
				if err != nil {
					continue
				}
				if sse.event(ev.Type, data) != nil {
					return
				}
			case pe := <-remote:
				data, ok := peerEventData(pe.data, allVisible)
				if !ok {
					continue
				}
				if sse.event(pe.name, data) != nil {
					return
				}
			}
		}
	}
}

// eventFanInPeers returns the peers whose event streams a request should
// relay: none when the request was forwarded by a peer or no forwarder can
// stream peers, otherwise every other peer (only nodeID's, when set).
func eventFanInPeers(r *http.Request, fwd VMPeerResolver, nodeID string) []string {
	if fwd == nil || r.Header.Get(HeaderForwardedBy) != "" || r.Header.Get(HeaderVia) != "" {
		return nil
	}
	lister, ok := fwd.(VMPeerLister)
	if !ok {
		return nil
	}
	if _, ok := fwd.(VMPeerEventStreamer); !ok {
		return nil
	}
	self := strings.TrimSpace(fwd.SelfID())
	if nodeID != "" && nodeID == self {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range lister.Peers() {
		p = strings.TrimSpace(p)
		if p == "" || p == self || seen[p] || (nodeID != "" && p != nodeID) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// peerEventData returns a peer's event as the caller may see it. Unless they may
// read every VM's environment and logs, only the fields this daemon knows to be
// public are passed on; an event that can't be read is dropped.
func peerEventData(data []byte, allVisible bool) ([]byte, bool) {
	if allVisible {
		return data, true
	}
	var ev nexusv1.VmEvent
	if err := wire.Unmarshal(data, &ev); err != nil {
		return nil, false
	}
	// Labels are public like tags: the VM's own and the ones Nexus sets.
	// Other metadata is not sent by this daemon, so not known to be public.
	ev.Metadata = exitDetailMetadata(ev.GetMetadata().GetFields()[exitDetailKey].GetStringValue())
	if ev.Meta != nil {
		ev.Meta.Metadata = nil
	}
	out, err := wire.Marshal(&ev)
	return out, err == nil
}

// exitDetailKey is where a VmEvent's metadata has the exit detail, which the
// message has no field for.
const exitDetailKey = "exit_detail"

func exitDetailMetadata(detail string) *structpb.Struct {
	if detail == "" {
		return nil
	}
	return &structpb.Struct{Fields: map[string]*structpb.Value{exitDetailKey: structpb.NewStringValue(detail)}}
}

// VMEventProto is ev as its workfort.nexus.v1.VmEvent message, the data of a
// GET /v1/vms/events frame.
func VMEventProto(ev app.VMEvent) *nexusv1.VmEvent {
	m := &nexusv1.VmEvent{
		Meta:   &commonv1.EventMeta{Source: "nexus", Subject: ev.VMID},
		Type:   ev.Type,
		VmId:   ev.VMID,
		VmName: ev.VMName,
		NodeId: ev.NodeID,
		Owner:  ev.Owner,
		RunsAs: ev.RunsAs,
		State:  ev.State,
		Reason: ev.Reason,
		Tags:   ev.Tags,
		Labels: ev.Labels,

		Metadata:  exitDetailMetadata(ev.ExitDetail),
		ProjectId: ev.ProjectID,
		Endpoints: eventwire.VMEndpoints(ev.Endpoints),
	}
	if ev.ExitCode != nil {
		m.ExitCode = proto.Int32(int32(*ev.ExitCode)) //nolint:gosec // a process exit code
	}
	if at, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
		m.Timestamp = timestamppb.New(at)
	}
	if ev.DrainDeadline != nil {
		m.DrainDeadline = timestamppb.New(*ev.DrainDeadline)
	}
	return m
}

type peerEvent struct {
	name string
	data []byte
}

// relayPeerEvents copies peer's event stream into out until ctx ends,
// reconnecting with backoff when the stream fails.
func relayPeerEvents(ctx context.Context, st VMPeerEventStreamer, peer, rawQuery string, out chan<- peerEvent) {
	delay := peerEventRetryFirst
	for ctx.Err() == nil {
		body, err := st.StreamPeerEvents(ctx, peer, rawQuery)
		if err == nil {
			if readSSE(ctx, body, out) {
				delay = peerEventRetryFirst
			}
			body.Close()
		} else {
			log.Debug("vm events: peer stream failed", "peer", peer, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, peerEventRetryMax)
	}
}

// readSSE parses events from r into out. It reports whether any event was
// read.
func readSSE(ctx context.Context, r io.Reader, out chan<- peerEvent) bool {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var name string
	var data [][]byte
	got := false
	for sc.Scan() {
		line := sc.Bytes()
		switch {
		case len(line) == 0:
			if len(data) > 0 {
				ev := peerEvent{name: name, data: bytes.Join(data, []byte("\n"))}
				select {
				case out <- ev:
					got = true
				case <-ctx.Done():
					return got
				}
			}
			name, data = "", nil
		case line[0] == ':':
		case bytes.HasPrefix(line, []byte("event:")):
			name = strings.TrimSpace(string(line[len("event:"):]))
		case bytes.HasPrefix(line, []byte("data:")):
			d := bytes.TrimPrefix(line[len("data:"):], []byte(" "))
			data = append(data, append([]byte(nil), d...))
		}
	}
	return got
}

// PeerEventsPath returns the request path (with query) for a peer's event
// stream.
func PeerEventsPath(rawQuery string) string {
	if rawQuery == "" {
		return "/v1/vms/events"
	}
	return "/v1/vms/events?" + rawQuery
}
