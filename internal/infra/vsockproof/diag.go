// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"encoding/binary"
	"fmt"
)

// AF_VSOCK sock_diag wire constants (include/uapi/linux/vm_sockets_diag.h).
const (
	AFVsock            = 40
	sockDiagByFamily   = 20
	nlmFRequest        = 0x1
	nlmFDump           = 0x300
	nlmsgHdrLen        = 16
	nlmsgDone          = 3
	nlmsgError         = 2
	vsockDiagReqLen    = 24
	vsockDiagMsgLen    = 32
	VsockStateListen   = 10 // TCP_LISTEN
	VsockStateEstab    = 1  // TCP_ESTABLISHED
	VMAddrCIDHost      = 2
	MinEphemeralPort   = 1024
	allStates          = 0xffffffff
	sockDiagRecvBuffer = 1 << 16
)

// VsockSocket is one decoded vsock_diag_msg.
type VsockSocket struct {
	Type    uint8  `json:"type"`
	State   uint8  `json:"state"`
	SrcCID  uint32 `json:"src_cid"`
	SrcPort uint32 `json:"src_port"`
	DstCID  uint32 `json:"dst_cid"`
	DstPort uint32 `json:"dst_port"`
	Inode   uint32 `json:"inode"`
}

// Listening reports whether the socket is a listener.
func (s VsockSocket) Listening() bool { return s.State == VsockStateListen }

// EncodeDiagRequest builds an NLM_F_DUMP SOCK_DIAG_BY_FAMILY request for
// all AF_VSOCK sockets in the caller's netns.
func EncodeDiagRequest(seq uint32) []byte {
	b := make([]byte, nlmsgHdrLen+vsockDiagReqLen)
	le := binary.LittleEndian
	le.PutUint32(b[0:], uint32(len(b)))
	le.PutUint16(b[4:], sockDiagByFamily)
	le.PutUint16(b[6:], nlmFRequest|nlmFDump)
	le.PutUint32(b[8:], seq)
	r := b[nlmsgHdrLen:]
	r[0] = AFVsock
	le.PutUint32(r[4:], allStates)
	le.PutUint32(r[8:], 0)           // vdiag_ino: any
	le.PutUint32(r[12:], 0)          // vdiag_show
	le.PutUint32(r[16:], 0xffffffff) // cookie: no cookie
	le.PutUint32(r[20:], 0xffffffff)
	return b
}

// DecodeDiagResponse parses one recv buffer of netlink messages. done is
// true once NLMSG_DONE was seen.
func DecodeDiagResponse(buf []byte) (socks []VsockSocket, done bool, err error) {
	le := binary.LittleEndian
	for len(buf) >= nlmsgHdrLen {
		l := int(le.Uint32(buf[0:]))
		typ := le.Uint16(buf[4:])
		if l < nlmsgHdrLen || l > len(buf) {
			return socks, done, fmt.Errorf("vsockproof: bad netlink length %d", l)
		}
		body := buf[nlmsgHdrLen:l]
		switch typ {
		case nlmsgDone:
			return socks, true, nil
		case nlmsgError:
			if len(body) >= 4 {
				if code := int32(le.Uint32(body)); code != 0 {
					return socks, true, fmt.Errorf("vsockproof: sock_diag error %d", -code)
				}
			}
		case sockDiagByFamily:
			if len(body) < vsockDiagMsgLen {
				return socks, done, fmt.Errorf("vsockproof: short vsock_diag_msg (%d)", len(body))
			}
			if body[0] != AFVsock {
				return socks, done, fmt.Errorf("vsockproof: unexpected family %d", body[0])
			}
			socks = append(socks, VsockSocket{
				Type:    body[1],
				State:   body[2],
				SrcCID:  le.Uint32(body[4:]),
				SrcPort: le.Uint32(body[8:]),
				DstCID:  le.Uint32(body[12:]),
				DstPort: le.Uint32(body[16:]),
				Inode:   le.Uint32(body[20:]),
			})
		}
		buf = buf[(l+3)&^3:]
	}
	return socks, done, nil
}

// Mode is the proof job mode, which fixes how many vsock listeners C may
// hold.
type Mode string

const (
	ModeOffline   Mode = "offline"
	ModeInference Mode = "inference"
)

// VerifyListeners enforces the listener policy inside C: zero listeners for
// offline mode; exactly one, the Nexus ephemeral listener (VMADDR_CID_HOST
// or any CID, port >= 1024, inode nexusInode), for inference mode.
func VerifyListeners(mode Mode, socks []VsockSocket, nexusInode uint32) error {
	var listeners []VsockSocket
	for _, s := range socks {
		if s.Listening() {
			listeners = append(listeners, s)
		}
	}
	switch mode {
	case ModeOffline:
		if len(listeners) != 0 {
			return fmt.Errorf("%w: offline mode has %d vsock listeners", ErrRefused, len(listeners))
		}
	case ModeInference:
		if len(listeners) != 1 {
			return fmt.Errorf("%w: inference mode has %d vsock listeners, want 1", ErrRefused, len(listeners))
		}
		l := listeners[0]
		if l.Inode != nexusInode {
			return fmt.Errorf("%w: listener inode %d is not the Nexus listener %d", ErrRefused, l.Inode, nexusInode)
		}
		if l.SrcPort < MinEphemeralPort {
			return fmt.Errorf("%w: Nexus listener on privileged port %d", ErrRefused, l.SrcPort)
		}
	default:
		return fmt.Errorf("vsockproof: unknown mode %q", mode)
	}
	return nil
}
