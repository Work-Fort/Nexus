// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Control frame types of the tunnel protocol.
const (
	msgRegister     = "register"
	msgRegistered   = "registered"
	msgLeaseUpdated = "lease_updated"
	msgStreamOpen   = "stream_open"
	msgStreamReady  = "stream_ready"
	msgStreamClose  = "stream_close"
	msgError        = "error"
)

// reasonReadyTimeout ends a stream the client never acknowledged.
const reasonReadyTimeout = "stream_ready timeout"

// Sides that end a stream, logged with every stream close.
const (
	// sideClient: the tunnel client sent stream_close.
	sideClient = domain.RemoteDeviceStreamSideClient
	// sideTCP: the TCP connection to the lease's listener ended (read or
	// write).
	sideTCP = domain.RemoteDeviceStreamSideTCP
	// sideBridge: the bridge ended the stream (ready timeout, lease release,
	// tunnel write failure or disconnect, protocol violation).
	sideBridge = domain.RemoteDeviceStreamSideBridge
)

// RegisteredDevice is one device of a register snapshot.
type RegisteredDevice struct {
	Kind    string `json:"kind"`
	Serial  string `json:"serial"`
	Label   string `json:"label,omitempty"`
	LocalID string `json:"local_id,omitempty"`
	// Busy reports that another process on the client host holds the
	// device. It is advisory and replaced by every snapshot.
	Busy bool `json:"busy,omitempty"`
	// SessionOnly: the share has no standing grants (see session_grants.go).
	SessionOnly bool `json:"session_only,omitempty"`
}

// The control frames are the workfort.nexus.v1 remote device tunnel messages,
// decoded and encoded with Proto's wire helpers: snake_case names on output,
// snake_case or lowerCamelCase accepted on input, unknown fields ignored, and
// fields at their default value (an ended lease, an empty device list, a
// false busy) left out.

// frameType is the type field every control frame starts with; it selects
// the message a frame decodes into.
type frameType struct {
	Type string `json:"type"`
}

// registeredDevices is the device list of a register frame.
func registeredDevices(f *nexusv1.RegisterRemoteDevicesFrame) []RegisteredDevice {
	out := make([]RegisteredDevice, 0, len(f.GetDevices()))
	for _, d := range f.GetDevices() {
		out = append(out, RegisteredDevice{Kind: d.GetKind(), Serial: d.GetSerial(), Label: d.GetLabel(), LocalID: d.GetLocalId(), Busy: d.GetBusy(), SessionOnly: d.GetSessionOnly()})
	}
	return out
}

// rfc3339 formats t as RFC 3339 in UTC; the zero time is empty.
func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// LeaseProto is l as its workfort.nexus.v1.RemoteDeviceLease message, as sent
// in lease_updated frames and answered by the lease endpoints.
func LeaseProto(l domain.RemoteDeviceLease) *nexusv1.RemoteDeviceLease {
	m := &nexusv1.RemoteDeviceLease{LeaseId: l.LeaseID, DeviceId: l.DeviceID, Lessee: l.Lessee, VmId: l.VMID, JobId: l.JobID,
		LeasedAt: rfc3339(l.LeasedAt), Endpoint: l.Endpoint, LentBy: l.LentBy}
	if l.ExpiresAt != nil {
		m.ExpiresAt = rfc3339(*l.ExpiresAt)
	} else if l.UntilRevoked {
		// No timer ends the lease: it lasts until it is revoked or its
		// session ends.
		m.UntilRevoked = true
	}
	if c := l.LastStreamClose; c != nil {
		m.LastStreamClose = &nexusv1.RemoteDeviceStreamClose{Reason: c.Reason, Side: c.Side, ClosedAt: rfc3339(c.ClosedAt)}
	}
	return m
}

// tunnel is one connected client.
type tunnel struct {
	m       *Manager
	ws      *websocket.Conn
	owner   string
	session string // unique per tunnel; binds cluster ownership claims

	writeMu sync.Mutex

	// Control frames leave in the order they were queued. Frames that
	// report a commit (registered, lease_updated, stream_open) are queued
	// while the commit's m.mu is held, so they go out in commit order;
	// one flusher at a time writes them without holding m.mu over I/O.
	ctrlMu   sync.Mutex
	ctrlQ    []ctrlFrame
	ctrlBusy bool
	ctrlSeq  uint64 // frames queued so far
	ctrlSent uint64 // frames written (or failed) so far
	ctrlCond *sync.Cond

	// guarded by m.mu
	devices map[string]*device // by kind + "\x00" + serial
	streams map[uint32]*stream
	nextID  uint32

	done      chan struct{}
	closeOnce sync.Once

	// streamWG counts the local stream goroutines (handleConn and pumpToTCP)
	// of this tunnel's devices; Add only under m.mu while the device is
	// registered, so cleanup's Wait joins every one before the cluster release.
	streamWG sync.WaitGroup
}

func devKey(kind, serial string) string { return kind + "\x00" + serial }

// Serve runs the tunnel protocol on ws for a client authenticated as owner,
// until the connection ends. It unregisters the client's devices, ending
// their leases, before it returns.
func (m *Manager) Serve(ws *websocket.Conn, owner string) {
	t := &tunnel{m: m, ws: ws, owner: owner, session: newSessionID(), devices: make(map[string]*device), streams: make(map[uint32]*stream), done: make(chan struct{})}
	t.ctrlCond = sync.NewCond(&t.ctrlMu)
	m.mu.Lock()
	m.conns[t] = struct{}{}
	m.mu.Unlock()
	m.opts.Log.Info("remote device tunnel connected", "owner", owner, "remote", ws.RemoteAddr().String())

	go t.pingLoop()
	t.readLoop()
	t.shutdown("")
	t.cleanup()
	m.opts.Log.Info("remote device tunnel disconnected", "owner", owner)
}

func (t *tunnel) shutdown(reason string) {
	t.closeOnce.Do(func() {
		close(t.done)
		if reason != "" {
			_ = t.ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, reason), time.Now().Add(time.Second))
		}
		_ = t.ws.Close()
	})
}

// cleanup unregisters every device of t and ends their leases and streams.
func (t *tunnel) cleanup() {
	m := t.m
	m.mu.Lock()
	delete(m.conns, t)
	var leases []*lease
	var owned []*device
	for k, d := range t.devices {
		owned = append(owned, d)
		delete(t.devices, k)
		if m.devices[d.id] == d {
			delete(m.devices, d.id)
		}
		leases = append(leases, d.leasesLocked()...)
	}
	streams := make([]*stream, 0, len(t.streams))
	for _, s := range t.streams {
		streams = append(streams, s)
	}
	m.mu.Unlock()
	for _, l := range leases {
		m.release(l, "tunnel disconnected")
	}
	for _, s := range streams {
		s.close("tunnel disconnected", sideBridge, false)
	}
	// Join every local stream goroutine: no stream of this session is still
	// running when the cluster releases its devices.
	t.streamWG.Wait()
	// Local teardown is joined; release in the cluster only what is verified quiesced.
	m.releaseDevices(owned, "tunnel disconnected")
}

func (t *tunnel) pingLoop() {
	tick := time.NewTicker(t.m.opts.PingInterval)
	defer tick.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tick.C:
			if err := t.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(t.m.opts.WriteTimeout)); err != nil {
				t.shutdown("")
				return
			}
			t.renewDevices()
		}
	}
}

func (t *tunnel) extendRead() {
	_ = t.ws.SetReadDeadline(time.Now().Add(t.m.opts.ReadTimeout))
}

func (t *tunnel) readLoop() {
	// Leave room for the stream id and a JSON register snapshot; an oversized
	// data frame below this limit is refused per stream, above it the
	// connection is closed.
	t.ws.SetReadLimit(2*MaxFramePayload + 4)
	t.extendRead()
	t.ws.SetPongHandler(func(string) error { t.extendRead(); return nil })
	for {
		typ, data, err := t.ws.ReadMessage()
		if err != nil {
			return
		}
		t.extendRead()
		switch typ {
		case websocket.TextMessage:
			t.handleControl(data)
		case websocket.BinaryMessage:
			t.handleData(data)
		}
	}
}

func (t *tunnel) handleControl(data []byte) {
	var head frameType
	if err := json.Unmarshal(data, &head); err != nil {
		t.sendError("bad_message", "control frames are JSON objects")
		return
	}
	switch head.Type {
	case msgRegister:
		var f nexusv1.RegisterRemoteDevicesFrame
		if !t.decode(data, &f) {
			return
		}
		t.register(registeredDevices(&f))
	case msgStreamReady:
		var f nexusv1.RemoteDeviceStreamReadyFrame
		if !t.decode(data, &f) {
			return
		}
		if s := t.stream(f.GetStreamId()); s != nil {
			s.markReady()
		}
	case msgStreamClose:
		var f nexusv1.RemoteDeviceStreamCloseFrame
		if !t.decode(data, &f) {
			return
		}
		if s := t.stream(f.GetStreamId()); s != nil {
			reason := f.GetReason()
			if reason == "" {
				reason = "closed by client"
			}
			s.close(reason, sideClient, false)
		}
	default:
		t.sendError("unknown_type", "unknown control frame type "+head.Type)
	}
}

// decode decodes a control frame into m, answering bad_message if it doesn't
// fit.
func (t *tunnel) decode(data []byte, m proto.Message) bool {
	if err := wire.Unmarshal(data, m); err != nil {
		t.sendError("bad_message", "control frames are JSON objects")
		return false
	}
	return true
}

func (t *tunnel) stream(id uint32) *stream {
	t.m.mu.Lock()
	defer t.m.mu.Unlock()
	return t.streams[id]
}

func (t *tunnel) handleData(data []byte) {
	if len(data) < 4 {
		t.sendError("bad_frame", "a data frame starts with a 4-byte stream id")
		return
	}
	id := binary.BigEndian.Uint32(data[:4])
	s := t.stream(id)
	if s == nil {
		return // already closed; late bytes are dropped
	}
	payload := data[4:]
	if len(payload) > MaxFramePayload {
		t.sendError("frame_too_large", "data frames carry at most 262144 bytes")
		s.close("frame too large", sideBridge, true)
		return
	}
	s.write(payload)
}

// register applies a full snapshot of the client's attached devices.
func (t *tunnel) register(devs []RegisteredDevice) {
	m := t.m
	m.regMu.RLock()
	defer m.regMu.RUnlock()
	now := m.opts.Now().UTC()
	set := make([]RegisterDevice, len(devs))
	for i, rd := range devs {
		set[i] = RegisterDevice{Kind: rd.Kind, Serial: rd.Serial}
	}
	verdicts := ValidateRegisterSet(set)
	want := make(map[string]RegisteredDevice, len(devs))
	var order []string
	for i, rd := range devs {
		if err := domain.ValidateRemoteDeviceKind(rd.Kind); err != nil {
			t.sendError("bad_device", err.Error())
			continue
		}
		if verdicts[i] != nil || len(rd.Label) > 256 || len(rd.LocalID) > 256 {
			t.sendError("bad_device", "a device needs a kind and a serial, unique in the frame; serial, label and local_id are at most 256 characters")
			continue
		}
		k := devKey(rd.Kind, rd.Serial)
		order = append(order, k)
		want[k] = rd
	}

	var ended []*lease
	var dropped []*device
	var moved []*device
	m.mu.Lock()
	for k, d := range t.devices {
		// A device that becomes session-only, or stops being so, is another
		// share: nothing allowed on the one holds on the other.
		if rd, keep := want[k]; keep && rd.SessionOnly == d.sessionOnly {
			continue
		}
		delete(t.devices, k)
		if m.devices[d.id] == d {
			delete(m.devices, d.id)
		}
		dropped = append(dropped, d)
		ended = append(ended, d.leasesLocked()...)
	}
	var fresh []string
	for _, k := range order {
		if _, ok := t.devices[k]; ok {
			continue
		}
		rd := want[k]
		fresh = append(fresh, k)
		// The same device registered by another tunnel of the owner (a
		// reconnect racing the old connection's timeout) moves here: the old
		// session is quiesced locally before this one claims.
		for _, other := range m.devices {
			if other.tun != t && other.owner == t.owner && other.kind == rd.Kind && other.serial == rd.Serial {
				delete(m.devices, other.id)
				delete(other.tun.devices, k)
				moved = append(moved, other)
				ended = append(ended, other.leasesLocked()...)
			}
		}
	}
	m.mu.Unlock()

	for _, l := range ended {
		m.release(l, "device unregistered")
	}
	// Join the local streams of the unregistered and moved devices before the
	// cluster releases them (moved ones are released by the claim below).
	for _, d := range dropped {
		d.streamWG.Wait()
	}
	for _, d := range moved {
		d.streamWG.Wait()
	}
	m.releaseDevices(dropped, "device unregistered")

	// Claim every new device in the cluster before advertising it. A refused
	// device gets an "error" frame; the rest of the set still registers.
	type claimed struct {
		key, id string
		epoch   uint64
	}
	claims := make(map[string]claimed, len(fresh))
	prevID := map[string]string{}
	for _, d := range moved {
		prevID[devKey(d.kind, d.serial)] = d.id
	}
	for _, k := range fresh {
		rd := want[k]
		proposed := prevID[k]
		if proposed == "" {
			proposed = "rdev_" + nxid.New()
		}
		key, id, epoch, err := m.claimDevice(context.Background(), t.owner, rd, t.session, proposed)
		if err != nil {
			code := "unavailable"
			if errors.Is(err, ErrAlreadyOwned) {
				code = "already_owned"
			}
			t.sendError(code, "device "+rd.Kind+" "+rd.Serial+" not registered: "+err.Error())
			continue
		}
		claims[k] = claimed{key: key, id: id, epoch: epoch}
	}

	reply := make([]*nexusv1.RegisteredRemoteDevice, 0, len(order))
	m.mu.Lock()
	for _, k := range order {
		rd := want[k]
		d, ok := t.devices[k]
		if !ok {
			c, ok := claims[k]
			if !ok {
				continue
			}
			d = &device{id: c.id, kind: rd.Kind, serial: rd.Serial, owner: t.owner, connectedAt: now, sessionOnly: rd.SessionOnly, tun: t, key: c.key, session: t.session, epoch: c.epoch}
			t.devices[k] = d
			m.devices[d.id] = d
		}
		d.label, d.localID, d.busy = rd.Label, rd.LocalID, rd.Busy
		reply = append(reply, &nexusv1.RegisteredRemoteDevice{Id: d.id, Kind: d.kind, Serial: d.serial, LocalId: d.localID})
	}
	// Queued under m.mu: no lease_updated for these devices can be queued
	// before their registered frame.
	seq := t.enqueue(&nexusv1.RemoteDevicesRegisteredFrame{Type: msgRegistered, Devices: reply}, nil)
	m.mu.Unlock()
	t.flush(seq)
	if len(fresh) > 0 {
		m.WakeStandingGrants()
	}
}

// ctrlFrame is one queued control frame and the result of its write.
type ctrlFrame struct {
	seq  uint64
	data []byte
	err  *error
}

// enqueue queues m as a control frame and returns its sequence number. It
// never blocks on the connection, so it may be called under m.mu: frames
// queued under one lock leave in that lock's order. Pair it with flush.
func (t *tunnel) enqueue(m proto.Message, errOut *error) uint64 {
	if t == nil {
		return 0
	}
	b, err := wire.Marshal(m)
	t.ctrlMu.Lock()
	defer t.ctrlMu.Unlock()
	if t.ctrlCond == nil {
		t.ctrlCond = sync.NewCond(&t.ctrlMu)
	}
	t.ctrlSeq++
	if err != nil {
		if errOut != nil {
			*errOut = err
		}
		// keep the sequence dense; an unmarshalable frame is skipped
		t.ctrlQ = append(t.ctrlQ, ctrlFrame{seq: t.ctrlSeq, err: errOut})
		return t.ctrlSeq
	}
	t.ctrlQ = append(t.ctrlQ, ctrlFrame{seq: t.ctrlSeq, data: b, err: errOut})
	return t.ctrlSeq
}

// flush writes queued control frames in FIFO order until frame seq is
// written. Only one goroutine writes at a time; others wait for it. It must
// not be called under m.mu.
func (t *tunnel) flush(seq uint64) {
	if t == nil || seq == 0 {
		return
	}
	t.ctrlMu.Lock()
	defer t.ctrlMu.Unlock()
	for t.ctrlSent < seq {
		if t.ctrlBusy {
			t.ctrlCond.Wait()
			continue
		}
		if len(t.ctrlQ) == 0 {
			return
		}
		f := t.ctrlQ[0]
		t.ctrlQ = t.ctrlQ[1:]
		t.ctrlBusy = true
		t.ctrlMu.Unlock()
		if f.data != nil {
			t.writeMu.Lock()
			_ = t.ws.SetWriteDeadline(time.Now().Add(t.m.opts.WriteTimeout))
			err := t.ws.WriteMessage(websocket.TextMessage, f.data)
			t.writeMu.Unlock()
			if err != nil && f.err != nil {
				*f.err = err
			}
		}
		t.ctrlMu.Lock()
		t.ctrlBusy = false
		t.ctrlSent = f.seq
		t.ctrlCond.Broadcast()
	}
}

// send writes m as a text control frame after every frame queued before it.
func (t *tunnel) send(m proto.Message) error {
	if t == nil {
		return errors.New("no tunnel")
	}
	var err error
	t.flush(t.enqueue(m, &err))
	return err
}

func (t *tunnel) sendBinary(streamID uint32, payload []byte) error {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, streamID)
	copy(frame[4:], payload)
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_ = t.ws.SetWriteDeadline(time.Now().Add(t.m.opts.WriteTimeout))
	return t.ws.WriteMessage(websocket.BinaryMessage, frame)
}

func (t *tunnel) sendError(code, message string) {
	_ = t.send(&nexusv1.RemoteDeviceTunnelErrorFrame{Type: msgError, Code: code, Message: message})
}

// sendLeaseUpdated tells the client about the lease with generation gen,
// or, when l is nil, that it ended. gen is from Nexus's own record.
func (t *tunnel) sendLeaseUpdated(deviceID string, gen uint64, l *domain.RemoteDeviceLease) {
	t.flush(t.queueLeaseUpdated(deviceID, gen, l))
}

// queueLeaseUpdated queues the lease_updated frame of sendLeaseUpdated
// without writing it; call it under m.mu in the commit's critical section
// and flush the returned sequence after unlocking.
func (t *tunnel) queueLeaseUpdated(deviceID string, gen uint64, l *domain.RemoteDeviceLease) uint64 {
	if t == nil {
		return 0
	}
	f := &nexusv1.RemoteDeviceLeaseUpdatedFrame{Type: msgLeaseUpdated, DeviceId: deviceID, LeaseGeneration: gen}
	if l != nil {
		f.Lease = LeaseProto(*l)
	}
	return t.enqueue(f, nil)
}

// stream is one TCP connection to a lease's listener, carried over the
// tunnel.
type stream struct {
	id  uint32
	t   *tunnel
	l   *lease
	tcp net.Conn

	openedAt time.Time
	// toDevice counts bytes read from TCP and sent to the client;
	// fromDevice counts bytes received from the client and written to TCP.
	toDevice   atomic.Int64
	fromDevice atomic.Int64

	ready     chan struct{}
	readyOnce sync.Once
	out       chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

// markReady marks the stream acknowledged by the client. The device is
// evidently usable, so its busy report and the lease's last stream close
// are cleared.
func (s *stream) markReady() {
	s.readyOnce.Do(func() {
		m := s.t.m
		m.mu.Lock()
		select {
		case <-s.done: // a late stream_ready for a stream already closed
		default:
			s.l.dev.busy = false
			s.l.lastClose = nil
		}
		m.mu.Unlock()
		close(s.ready)
	})
}

// truncateReason caps reason at MaxRemoteDeviceStreamCloseReason bytes
// without splitting a UTF-8 sequence.
func truncateReason(reason string) string {
	limit := domain.MaxRemoteDeviceStreamCloseReason
	if len(reason) <= limit {
		return reason
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut]
}

// write queues payload for the TCP side, waiting while the queue is full.
func (s *stream) write(payload []byte) {
	b := append([]byte(nil), payload...)
	select {
	case s.out <- b:
	case <-s.done:
	}
}

// close ends the stream once and logs one line saying why and which side
// ended it; notify tells the client with stream_close.
func (s *stream) close(reason, side string, notify bool) {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.tcp.Close()
		m := s.t.m
		level := slog.LevelInfo
		if reason == reasonReadyTimeout {
			level = slog.LevelWarn
		}
		m.opts.Log.Log(context.Background(), level, "remote device stream closed",
			"lease", s.l.id, "device", s.l.dev.id, "stream", s.id,
			"reason", reason, "side", side,
			"bytes_to_device", s.toDevice.Load(), "bytes_from_device", s.fromDevice.Load(),
			"duration", m.opts.Now().Sub(s.openedAt))
		m.mu.Lock()
		s.l.lastClose = &domain.RemoteDeviceStreamClose{Reason: truncateReason(reason), Side: side, ClosedAt: m.opts.Now().UTC()}
		if s.t.streams[s.id] == s {
			delete(s.t.streams, s.id)
		}
		if s.l.streams[s.id] == s {
			delete(s.l.streams, s.id)
		}
		m.mu.Unlock()
		if notify {
			_ = s.t.send(&nexusv1.RemoteDeviceStreamCloseFrame{Type: msgStreamClose, StreamId: s.id, Reason: reason})
		}
	})
}

func (m *Manager) acceptLoop(l *lease) {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		go m.handleConn(l, c)
	}
}

func remoteIP(c net.Conn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return host
}

// handleConn bridges one accepted TCP connection to the lease's device.
func (m *Manager) handleConn(l *lease, c net.Conn) {
	if l.clientIP != "" && remoteIP(c) != l.clientIP {
		m.opts.Log.Warn("remote device connection from another address refused", "lease", l.id, "remote", remoteIP(c))
		_ = c.Close()
		return
	}
	if l.shared {
		// It holds the device only while it is connected.
		var ok bool
		if c, ok = m.claimShared(l, c); !ok {
			_ = c.Close()
			return
		}
		defer m.endSession(l)
	}
	m.mu.Lock()
	t := l.dev.tun
	if l.closed || m.devices[l.dev.id] != l.dev {
		m.mu.Unlock()
		m.opts.Log.Info("remote device connection refused: lease ended", "lease", l.id, "device", l.dev.id, "remote", c.RemoteAddr().String())
		_ = c.Close()
		return
	}
	if l.authority != nil && l.authority.suspended && (!l.shared || m.unverifiableLocked(l)) {
		m.mu.Unlock()
		m.opts.Log.Info("remote device connection refused: authorization suspended", "lease", l.id, "device", l.dev.id)
		_ = c.Close()
		return
	}
	if max := maxStreams(l.dev.kind); max > 0 && len(l.streams) >= max {
		m.mu.Unlock()
		m.opts.Log.Info("remote device busy: second connection refused", "lease", l.id, "kind", l.dev.kind)
		_ = c.Close()
		return
	}
	t.nextID++
	if t.nextID == 0 {
		t.nextID = 1
	}
	s := &stream{id: t.nextID, t: t, l: l, tcp: c, openedAt: m.opts.Now(), ready: make(chan struct{}), out: make(chan []byte, 64), done: make(chan struct{})}
	t.streams[s.id] = s
	l.streams[s.id] = s
	devID := l.dev.id
	dev := l.dev
	open, berr := streamBinding(s.id, l)
	if berr != nil {
		delete(t.streams, s.id)
		delete(l.streams, s.id)
		m.mu.Unlock()
		m.opts.Log.Warn("remote device connection refused: no verified stream binding", "lease", l.id, "device", devID, "err", berr)
		_ = c.Close()
		return
	}
	// Counted under m.mu while the device is registered (checked above), so a
	// cleanup that unregistered it first never misses this goroutine.
	t.streamWG.Add(1)
	dev.streamWG.Add(1)
	defer t.streamWG.Done()
	defer dev.streamWG.Done()
	// Queued under m.mu, after the lease's lease_updated (queued when the
	// lease was committed under m.mu).
	var werr error
	seq := t.enqueue(open, &werr)
	m.mu.Unlock()
	if l.shared {
		// Fully closed before the device goes to the next connection.
		defer s.close("connection closed", sideTCP, true)
	}

	t.flush(seq)
	if err := werr; err != nil {
		s.close("tunnel write failed", sideBridge, false)
		return
	}
	timer := time.NewTimer(m.opts.ReadyTimeout)
	select {
	case <-s.ready:
		timer.Stop()
	case <-timer.C:
		s.close(reasonReadyTimeout, sideBridge, true)
		return
	case <-s.done:
		timer.Stop()
		return
	}

	t.streamWG.Add(1)
	dev.streamWG.Add(1)
	go func() {
		defer t.streamWG.Done()
		defer dev.streamWG.Done()
		s.pumpToTCP()
	}()
	s.pumpFromTCP()
}

func (s *stream) pumpToTCP() {
	for {
		select {
		case <-s.done:
			return
		case b := <-s.out:
			if !s.awaitAuthorized() {
				return
			}
			// Count before writing: the TCP peer can read the bytes and
			// close its socket before Write returns, and the close path
			// logs the counter.
			s.fromDevice.Add(int64(len(b)))
			n, err := s.tcp.Write(b)
			if n != len(b) {
				s.fromDevice.Add(int64(n - len(b)))
			}
			if err != nil {
				s.close("connection closed", sideTCP, true)
				return
			}
		}
	}
}

func (s *stream) pumpFromTCP() {
	buf := make([]byte, MaxFramePayload)
	for {
		n, err := s.tcp.Read(buf)
		if n > 0 {
			if !s.awaitAuthorized() {
				return
			}
			// Count before sending: the client can receive the frame and
			// answer with stream_close before sendBinary returns, and the
			// close path logs the counter.
			s.toDevice.Add(int64(n))
			if werr := s.t.sendBinary(s.id, buf[:n]); werr != nil {
				s.toDevice.Add(-int64(n))
				s.close("tunnel write failed", sideBridge, false)
				return
			}
		}
		if err != nil {
			s.close("connection closed", sideTCP, true)
			return
		}
	}
}

// streamBinding builds the stream_open frame of stream id on lease l, with
// the binding (kind, device_id, recipient, lease_id, lease_generation) taken
// only from Nexus's own record of the lease: never from the lease caller or
// lender, and never from anything the guest says. Called under m.mu.
//
// A lease whose binding can't be filled in completely opens no stream,
// except for a kind bridged before the binding existed ("adb"), which gets
// the older frame without any binding: a binding is never sent in part.
func streamBinding(id uint32, l *lease) (*nexusv1.RemoteDeviceStreamOpenFrame, error) {
	f := &nexusv1.RemoteDeviceStreamOpenFrame{Type: msgStreamOpen, StreamId: id, DeviceId: l.dev.id}
	recipient := l.lessee
	if recipient != "" && recipient == l.lentBy {
		return nil, fmt.Errorf("recipient is the lender")
	}
	if l.leaseID() == "" || l.generation == 0 || l.dev.kind == "" || l.dev.id == "" || recipient == "" {
		if l.dev.kind == domain.RemoteDeviceKindADB {
			return f, nil
		}
		return nil, fmt.Errorf("lease %q (generation %d, kind %q) has no verified recipient or generation", l.id, l.generation, l.dev.kind)
	}
	f.LeaseId, f.LeaseGeneration, f.Kind, f.Recipient = l.leaseID(), l.generation, l.dev.kind, recipient
	return f, nil
}
