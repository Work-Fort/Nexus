// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// The selftest parent never joins C itself: every operation that needs
// setns(C) (and so CAP_SYS_ADMIN) is a request to the short-lived privileged
// helper child over the SOCK_SEQPACKET control socket. The parent only
// receives fds and dials from its own (host root) namespace.

const (
	opDumpChild = "dump-child" // sock_diag AF_VSOCK dump inside C
	opDialChild = "dial-child" // AF_VSOCK connect from inside C
	opVerify    = "verify"     // ns_mode local, g2h_fallback 0, no uplinks
)

type probeRequest struct {
	Op   string `json:"op"`
	CID  uint32 `json:"cid,omitempty"`
	Port uint32 `json:"port,omitempty"`
}

type probeReply struct {
	Accepted bool                     `json:"accepted,omitempty"`
	Sockets  []vsockproof.VsockSocket `json:"sockets,omitempty"`
	Err      string                   `json:"error,omitempty"`
}

// childOps is what the privileged child does inside C; tests replace it.
type childOps struct {
	dump   func() ([]vsockproof.VsockSocket, error)
	dial   func(cid, port uint32) (bool, error)
	verify func() error
}

func liveChildOps(ns *os.File) childOps {
	return childOps{
		dump: func() ([]vsockproof.VsockSocket, error) { return vsockproof.DumpVsock(ns) },
		dial: func(cid, port uint32) (bool, error) {
			return vsockproof.ProbeConnect(ns, cid, port, 500*time.Millisecond)
		},
		verify: func() error { return vsockproof.VerifyChildNS(ns) },
	}
}

// handleProbe answers one request. Unknown ops are refused.
func handleProbe(ops childOps, raw []byte) probeReply {
	var req probeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return probeReply{Err: "bad request: " + err.Error()}
	}
	var rep probeReply
	var err error
	switch req.Op {
	case opDumpChild:
		rep.Sockets, err = ops.dump()
	case opDialChild:
		rep.Accepted, err = ops.dial(req.CID, req.Port)
	case opVerify:
		err = ops.verify()
	default:
		err = fmt.Errorf("unknown op %q", req.Op)
	}
	if err != nil {
		rep.Err = err.Error()
	}
	return rep
}

// serveProbes answers requests on sock until the peer closes it.
func serveProbes(sock *os.File, ops childOps) error {
	buf := make([]byte, 4096)
	for {
		n, err := sock.Read(buf)
		if n == 0 || err != nil {
			return nil // parent closed the control socket
		}
		out, _ := json.Marshal(handleProbe(ops, buf[:n]))
		if _, err := sock.Write(out); err != nil {
			return err
		}
	}
}

// probeClient is the unprivileged parent's side.
type probeClient struct{ sock *os.File }

func (p probeClient) call(req probeRequest) (probeReply, error) {
	raw, _ := json.Marshal(req)
	if _, err := p.sock.Write(raw); err != nil {
		return probeReply{}, err
	}
	buf := make([]byte, 1<<20)
	n, err := p.sock.Read(buf)
	if err != nil {
		return probeReply{}, err
	}
	var rep probeReply
	if err := json.Unmarshal(buf[:n], &rep); err != nil {
		return probeReply{}, err
	}
	if rep.Err != "" {
		return rep, errors.New(rep.Err)
	}
	return rep, nil
}
