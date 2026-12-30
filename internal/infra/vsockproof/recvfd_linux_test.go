// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// pipeEnds returns a read end, and n write ends of the same pipe to send. After closeAll, a read
// reports EOF only if every copy of every write end is closed.
func pipeEnds(t *testing.T, n int) (r *os.File, ws []*os.File, closeAll func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	ws = []*os.File{w}
	for len(ws) < n {
		fd, err := unix.FcntlInt(w.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, os.NewFile(uintptr(fd), "w"))
	}
	return r, ws, func() {
		for _, w := range ws {
			_ = w.Close()
		}
	}
}

func requireAllClosed(t *testing.T, r *os.File) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(r.Fd()), Events: unix.POLLIN}}
	if _, err := unix.Poll(fds, 0); err != nil || fds[0].Revents&unix.POLLHUP == 0 {
		t.Fatalf("a received fd is still open (poll %#x, %v)", fds[0].Revents, err)
	}
}

func TestRecvFDsRefusals(t *testing.T) {
	rights := func(ws []*os.File) []byte {
		var raw []int
		for _, w := range ws {
			raw = append(raw, int(w.Fd()))
		}
		return unix.UnixRights(raw...)
	}
	full := unix.CmsgSpace(4*scmMaxFDs) + cmsgSlack
	for name, c := range map[string]struct {
		send, want       int
		msg              []byte
		dataLen, oobLen  int
		passCred         bool
		wantErrSubstring string
	}{
		"no fds":                  {send: 0, want: 1, msg: []byte("x"), dataLen: recvDataLen, oobLen: full, wantErrSubstring: "0 fds"},
		"two fds":                 {send: 2, want: 1, msg: []byte("x"), dataLen: recvDataLen, oobLen: full, wantErrSubstring: "2 fds"},
		"the most fds":            {send: scmMaxFDs, want: 1, msg: []byte("x"), dataLen: recvDataLen, oobLen: full, wantErrSubstring: "253 fds"},
		"one fd, none wanted":     {send: 1, want: 0, msg: []byte("x"), dataLen: recvDataLen, oobLen: full, wantErrSubstring: "1 fds"},
		"MSG_TRUNC":               {send: 1, want: 1, msg: bytes.Repeat([]byte("x"), 9), dataLen: 8, oobLen: full, wantErrSubstring: "message truncated"},
		"MSG_CTRUNC, some fds":    {send: 4, want: 1, msg: []byte("x"), dataLen: 8, oobLen: unix.CmsgSpace(4), wantErrSubstring: "truncated"},
		"MSG_CTRUNC, right count": {send: 4, want: 2, msg: []byte("x"), dataLen: 8, oobLen: unix.CmsgSpace(8), wantErrSubstring: "truncated"},
		"MSG_CTRUNC, no room":     {send: 1, want: 1, msg: []byte("x"), dataLen: 8, oobLen: 0, wantErrSubstring: "truncated"},
		"foreign control message": {send: 1, want: 1, msg: []byte("x"), dataLen: 8, oobLen: full, passCred: true, wantErrSubstring: "unexpected control message"},
	} {
		t.Run(name, func(t *testing.T) {
			a, b, err := socketpair()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = a.Close(), b.Close() }()
			if c.passCred { // the kernel then adds SCM_CREDENTIALS to every message
				if err := unix.SetsockoptInt(int(b.Fd()), unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
					t.Fatal(err)
				}
			}
			r, ws, closeAll := pipeEnds(t, max(c.send, 1))
			var oob []byte
			if c.send > 0 {
				oob = rights(ws)
			}
			if err := unix.Sendmsg(int(a.Fd()), c.msg, oob, nil, 0); err != nil {
				t.Fatal(err)
			}
			closeAll()
			msg, files, err := recvFDs(b, c.want, c.dataLen, c.oobLen)
			if !errors.Is(err, ErrTransfer) || msg != nil || files != nil || !strings.Contains(err.Error(), c.wantErrSubstring) {
				t.Fatalf("got %q, %v, %v", msg, files, err)
			}
			requireAllClosed(t, r)
		})
	}
}

// A control message that does not parse is refused, but the fds parsed before it are returned so
// that they are closed.
func TestRightsOfUnparsed(t *testing.T) {
	good := unix.UnixRights(7, 8)
	short := bytes.Clone(unix.UnixRights(9))
	short[0] = 1 // cmsg_len below the header size (little endian)
	for name, tail := range map[string][]byte{"short header": {1, 2, 3}, "bad length": short} {
		fds, err := rightsOf(append(bytes.Clone(good), tail...))
		if err == nil || !strings.Contains(err.Error(), "unparsed") || len(fds) != 2 || fds[0] != 7 || fds[1] != 8 {
			t.Errorf("%s: %v, %v", name, fds, err)
		}
	}
	if fds, err := rightsOf(good); err != nil || len(fds) != 2 {
		t.Errorf("good: %v, %v", fds, err)
	}
}
