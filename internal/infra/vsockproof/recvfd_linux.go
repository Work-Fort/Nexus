// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const (
	recvDataLen = 4096
	// scmMaxFDs is the kernel's limit of fds in one message (SCM_MAX_FD): with room for all of
	// them every fd a peer sends is received, and so can be closed.
	scmMaxFDs = 253
	// cmsgSlack leaves room to see (and refuse) further control messages.
	cmsgSlack = 256
)

// ErrTransfer marks a refused SCM_RIGHTS message. No fd of it is left open.
var ErrTransfer = errors.New("vsockproof: fd transfer refused")

// RecvFDs receives one message carrying exactly want fds sent with SendFDs. A truncated
// message, a truncated, unparsed or foreign control message or any other fd count is refused,
// and then every fd received with it is closed.
func RecvFDs(sock *os.File, want int) ([]byte, []*os.File, error) {
	return recvFDs(sock, want, recvDataLen, unix.CmsgSpace(4*scmMaxFDs)+cmsgSlack)
}

func recvFDs(sock *os.File, want, dataLen, oobLen int) ([]byte, []*os.File, error) {
	buf, oob := make([]byte, dataLen), make([]byte, oobLen)
	var n, oobn, flags int
	for {
		var err error
		n, oobn, flags, _, err = unix.Recvmsg(int(sock.Fd()), buf, oob, unix.MSG_CMSG_CLOEXEC)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		break
	}
	fds, err := rightsOf(oob[:oobn])
	switch {
	case err != nil:
	case flags&unix.MSG_CTRUNC != 0:
		err = errors.New("control message truncated")
	case flags&unix.MSG_TRUNC != 0:
		err = errors.New("message truncated")
	case len(fds) != want:
		err = fmt.Errorf("%d fds, want exactly %d", len(fds), want)
	}
	if err != nil {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrTransfer, err)
	}
	files := make([]*os.File, 0, len(fds))
	for _, fd := range fds {
		files = append(files, os.NewFile(uintptr(fd), "scm-rights"))
	}
	return buf[:n], files, nil
}

// rightsOf returns every fd of the control messages in oob, also with an error, so that the
// caller can close them.
func rightsOf(oob []byte) ([]int, error) {
	var fds []int
	var errs []error
	for len(oob) > 0 {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			errs = append(errs, fmt.Errorf("unparsed control message: %w", err))
			break
		}
		oob = rest
		if hdr.Level != unix.SOL_SOCKET || hdr.Type != unix.SCM_RIGHTS {
			errs = append(errs, fmt.Errorf("unexpected control message (level %d, type %d)", hdr.Level, hdr.Type))
			continue
		}
		got, err := unix.ParseUnixRights(&unix.SocketControlMessage{Header: hdr, Data: data})
		if err != nil {
			errs = append(errs, fmt.Errorf("unparsed SCM_RIGHTS: %w", err))
			continue
		}
		fds = append(fds, got...)
	}
	return fds, errors.Join(errs...)
}
