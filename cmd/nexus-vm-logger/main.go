// SPDX-License-Identifier: Apache-2.0

// nexus-vm-logger appends a VM's output to its log file. The container
// runtime's shim runs it, usually as root, through containerd's binary:// log
// scheme. It needs no capabilities or setuid bit of its own.
//
// Usage (by the shim, which passes the log URI's query as arguments):
//
//	nexus-vm-logger log <path> marker <path>
//
// The VM's stdout is on fd 3 and its stderr on fd 4. Closing fd 5 tells the
// shim that the logger is ready.
//
// Each line is written as a framed record with its stream and the time it was
// received (see package vmlog), in one write per read, so the two streams'
// records never interleave within a line.
//
// The log must already exist: the daemon creates it, so that the daemon owns
// it. The marker is created once the log is open, and tells the daemon that the
// output is being captured.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/vmlog"
)

func main() {
	// The shim sends SIGTERM after it closed the VM's output, when the last of
	// it may still be in the pipes. End of file is what ends the logger.
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	out, err := setup(os.Args[1:])
	if err != nil {
		// Carry on without a log: with nobody reading its output the VM would
		// block. The missing marker tells the daemon.
		fmt.Fprintln(os.Stderr, "nexus-vm-logger:", err)
		out = io.Discard
	}
	os.NewFile(5, "ready").Close() //nolint:errcheck // the shim also takes the exit as ready

	var wg sync.WaitGroup
	for fd, name := range map[uintptr]string{3: "stdout", 4: "stderr"} {
		wg.Go(func() { drain(out, os.NewFile(fd, name), name, time.Now) })
	}
	wg.Wait()
	if err != nil {
		os.Exit(1)
	}
}

// setup opens the log and then creates the marker.
func setup(args []string) (io.Writer, error) {
	// Pairs, in any order: Kata's Go shim does not keep the query's order.
	opts := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		opts[args[i]] = args[i+1]
	}
	for _, name := range []string{"log", "marker"} {
		if !filepath.IsAbs(opts[name]) {
			return nil, fmt.Errorf("%s %q is not an absolute path", name, opts[name])
		}
	}
	f, err := openLog(opts["log"])
	if err != nil {
		return nil, err
	}
	m, err := os.OpenFile(opts["marker"], os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, m.Close()
}

// openLog opens an existing regular file for appending, without following a
// symlink. O_APPEND keeps the log free of holes when the daemon truncates it.
func openLog(path string) (*os.File, error) {
	// O_NONBLOCK: do not wait for the reader of a FIFO, which is refused below.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// drain copies in, the VM's stream, to out as framed records until end of
// file. Output that cannot be written, as on a full disk, is lost: the VM must
// never wait for its log.
func drain(out io.Writer, in io.Reader, stream string, now func() time.Time) {
	buf := make([]byte, 32<<10)
	var rec []byte
	for {
		n, err := in.Read(buf)
		if n > 0 {
			rec = vmlog.Frame(rec[:0], stream, now(), buf[:n])
			out.Write(rec) //nolint:errcheck // see above
		}
		if err != nil {
			return
		}
	}
}
