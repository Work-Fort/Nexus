// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// controlListener is selftest's parent↔child control channel as a
// SOCK_SEQPACKET Unix socket in a fresh 0700 temporary directory. Default
// sudo (closefrom=3) strips an inherited fd 3, so the privileged helper
// connects to this path instead; no setcap grant or `sudo -C 4` is needed.
// Exactly one connection is accepted, from root or the caller's own uid,
// then the socket and directory are removed.
type controlListener struct {
	Path string
	dir  string
	fd   int
}

func listenControl() (*controlListener, error) {
	dir, err := os.MkdirTemp("", "nexus-vsock-proof-")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	l := &controlListener{Path: filepath.Join(dir, "control.sock"), dir: dir, fd: -1}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		l.Close()
		return nil, err
	}
	l.fd = fd
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: l.Path}); err != nil {
		l.Close()
		return nil, fmt.Errorf("bind control socket: %w", err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Accept waits up to timeout for the helper, checks its credentials and
// closes the listener (one connection only).
func (l *controlListener) Accept(timeout time.Duration) (*os.File, error) {
	defer l.Close()
	pfd := []unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(pfd, int(timeout.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, errors.New("helper did not connect to the control socket in time")
		}
		break
	}
	nfd, _, err := unix.Accept4(l.fd, unix.SOCK_CLOEXEC)
	if err != nil {
		return nil, err
	}
	cred, err := unix.GetsockoptUcred(nfd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		_ = unix.Close(nfd)
		return nil, err
	}
	if cred.Uid != 0 && cred.Uid != uint32(os.Getuid()) {
		_ = unix.Close(nfd)
		return nil, fmt.Errorf("control socket peer uid %d refused", cred.Uid)
	}
	return os.NewFile(uintptr(nfd), "control"), nil
}

// Close removes the socket and its directory; it is idempotent.
func (l *controlListener) Close() {
	if l.fd >= 0 {
		_ = unix.Close(l.fd)
		l.fd = -1
	}
	if l.dir != "" {
		_ = os.RemoveAll(l.dir)
		l.dir = ""
	}
}

// openControl returns the child's control channel: the parent's socket path
// when given, else inherited fd 3.
func openControl(path string) (*os.File, error) {
	if path == "" {
		return os.NewFile(3, "parent"), nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != "control.sock" {
		return nil, fmt.Errorf("control socket %q: must be a clean absolute path to control.sock", path)
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("connect control socket: %w", err)
	}
	return os.NewFile(uintptr(fd), "parent"), nil
}

// runTokenBytes is the size of selftest's per-run control token (128 bits).
const runTokenBytes = 16

// newRunToken returns a fresh random per-run token, hex encoded.
func newRunToken() (string, error) {
	b := make([]byte, runTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// readRunToken reads the token selftest writes as the first line of the
// helper's stdin and checks its shape.
func readRunToken(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read run token from stdin: %w", err)
	}
	tok := strings.TrimSuffix(line, "\n")
	if b, err := hex.DecodeString(tok); err != nil || len(b) != runTokenBytes {
		return "", errors.New("run token on stdin is malformed")
	}
	return tok, nil
}

// checkHello binds the helper's hello to this run: its generation and token
// must equal the ones selftest chose, or the peer is refused.
func checkHello(h childHello, generation, token string) error {
	if h.Generation != generation {
		return fmt.Errorf("control peer refused: generation %q != %q", h.Generation, generation)
	}
	if len(h.Token) != len(token) || subtle.ConstantTimeCompare([]byte(h.Token), []byte(token)) != 1 {
		return errors.New("control peer refused: run token mismatch")
	}
	return nil
}
