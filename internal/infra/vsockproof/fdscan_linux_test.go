// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/procident"
)

var scanRef = procident.ProcRef{PID: 42, StartTime: 4242}

// fakeSource is a live process whose passes return the given errors in turn, then succeed.
func fakeSource(passes *int, errs ...error) fdSource {
	return fdSource{
		observe: func() (procident.ProcRef, error) { return scanRef, nil },
		exited:  func() error { return nil },
		pass: func() ([]FDInfo, error) {
			*passes++
			if *passes <= len(errs) && errs[*passes-1] != nil {
				return nil, errs[*passes-1]
			}
			return []FDInfo{{FD: *passes, Target: "/dev/null"}}, nil
		},
	}
}

func TestScanChurn(t *testing.T) {
	churn := fmt.Errorf("%w: fd 7", errFDClosed)
	for n := range maxFDScanPasses {
		passes := 0
		fds, err := fakeSource(&passes, slices.Repeat([]error{churn}, n)...).scan(scanRef)
		// Only the complete pass counts, never one merged with an earlier pass.
		if err != nil || passes != n+1 || len(fds) != 1 || fds[0].FD != n+1 {
			t.Errorf("%d passes with churn: %v, %v after %d passes", n, fds, err, passes)
		}
	}
	passes := 0
	fds, err := fakeSource(&passes, slices.Repeat([]error{churn}, 10)...).scan(scanRef)
	if !errors.Is(err, ErrFDChurn) || errors.Is(err, fs.ErrNotExist) || fds != nil || passes != maxFDScanPasses {
		t.Errorf("persistent churn: %v, %v after %d passes", fds, err, passes)
	}
}

func TestScanHardErrors(t *testing.T) {
	for _, want := range []error{unix.EPERM, unix.EACCES, unix.ESRCH, unix.EMFILE, fs.ErrNotExist} {
		passes := 0
		if fds, err := fakeSource(&passes, want).scan(scanRef); !errors.Is(err, want) || fds != nil || passes != 1 {
			t.Errorf("%v: %v, %v after %d passes", want, fds, err, passes)
		}
	}
	passes := 0
	s := fakeSource(&passes)
	s.pass = func() ([]FDInfo, error) { return nil, nil }
	if _, err := s.scan(scanRef); err == nil {
		t.Error("an empty descriptor table accepted")
	}
}

// The process is replaced, or exits, before the scan, during a pass, or between two passes.
func TestScanProcessReplaced(t *testing.T) {
	for name, change := range map[string]func(s *fdSource){
		"replaced": func(s *fdSource) {
			s.observe = func() (procident.ProcRef, error) { return procident.ProcRef{PID: 42, StartTime: 4243}, nil }
		},
		"gone": func(s *fdSource) {
			s.observe = func() (procident.ProcRef, error) { return procident.ProcRef{}, procident.ErrIdentity }
		},
		"not reaped": func(s *fdSource) { s.exited = func() error { return errors.New("process exited") } },
	} {
		for _, churn := range []bool{false, true} {
			for at := range 3 { // the check that sees the change
				passes, checks := 0, 0
				var errs []error
				if churn {
					errs = []error{errFDClosed, errFDClosed}
				}
				s := fakeSource(&passes, errs...)
				changed := s
				change(&changed)
				observe, exited := s.observe, s.exited
				s.observe = func() (procident.ProcRef, error) {
					checks++
					if checks > at {
						observe, exited = changed.observe, changed.exited
					}
					return observe()
				}
				s.exited = func() error { return exited() }
				fds, err := s.scan(scanRef)
				if at == 2 && !churn { // one pass, checked before and after
					if err != nil || checks != 2 {
						t.Errorf("%s after the scan: %v, %d checks", name, err, checks)
					}
					continue
				}
				if !errors.Is(err, procident.ErrIdentity) || fds != nil {
					t.Errorf("%s at check %d (churn %t): %v, %v", name, at, churn, fds, err)
				}
			}
		}
	}
	if _, err := ScanInstanceFDs("/proc", procident.ProcRef{PID: os.Getpid(), StartTime: 1}); !errors.Is(err, procident.ErrIdentity) {
		t.Errorf("scanned another instance: %v", err)
	}
	if _, err := ScanInstanceFDs("/proc", procident.ProcRef{PID: os.Getpid()}); !errors.Is(err, procident.ErrIdentity) {
		t.Errorf("scanned without a start time: %v", err)
	}
}

// openFDs counts this process's own descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

// child starts a process that stays until the test ends and holds a socket and two pipes. It has
// answered once before child returns: until then the dynamic linker and libc still open and close
// files, and two scans of it may differ. held are this process's own handles on the child's
// descriptors, indexed by the child's descriptor number.
func child(t *testing.T) (cmd *exec.Cmd, ref procident.ProcRef, held []*os.File) {
	t.Helper()
	keep := func(f *os.File, err error) *os.File {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	a, b, err := socketpair()
	keep(a, err)
	keep(b, nil)
	stdin, in, err := os.Pipe()
	keep(stdin, err)
	keep(in, nil)
	out, stdout, err := os.Pipe()
	keep(out, err)
	keep(stdout, nil)
	stderr := keep(os.OpenFile(os.DevNull, os.O_WRONLY, 0))

	// Shell builtins only, which open nothing; cat may keep a pipe of its own for splice.
	cmd = exec.Command("sh", "-c", `read -r x; echo "$x"; read -r x`)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.ExtraFiles = []*os.File{a}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if _, err := in.WriteString("x\n"); err != nil {
		t.Fatal(err)
	}
	if err := out.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(out, make([]byte, 2)); err != nil {
		t.Fatalf("child did not start: %v", err)
	}
	ref, err = procident.Observe("/proc", cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return cmd, ref, []*os.File{stdin, stdout, stderr, a}
}

type getfdFunc func(pidfd, fd, flags int) (int, error)

// heldGetfd stands in for pidfd_getfd where seccomp blocks it: it duplicates this process's own
// handle on the same open file. Whatever else the child has open it inherited from this process
// under the same number, for example from the shell that ran the tests.
func heldGetfd(held []*os.File) getfdFunc {
	return func(_, fd, _ int) (int, error) {
		if fd >= len(held) {
			if fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || fl&unix.FD_CLOEXEC != 0 {
				return -1, unix.EBADF
			}
			return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		}
		c, err := held[fd].SyscallConn()
		if err != nil {
			return -1, err
		}
		dup, derr := -1, error(nil)
		if err := c.Control(func(own uintptr) { dup, derr = unix.FcntlInt(own, unix.F_DUPFD_CLOEXEC, 0) }); err != nil {
			return -1, err
		}
		return dup, derr
	}
}

// requirePidfdGetfd set to 1 turns a blocked pidfd_getfd into a failure. The CI jobs that run
// directly on a host set it, so the real system call is always tested there.
const requirePidfdGetfd = "REQUIRE_PIDFD_GETFD"

// maySkipGetfd reports whether the kernel test may be skipped after pidfd_getfd failed with err.
// The default seccomp profile of containers refuses the call with EPERM (or ENOSYS).
func maySkipGetfd(err error, require string) bool {
	return require != "1" && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS))
}

func TestMaySkipGetfd(t *testing.T) {
	for _, c := range []struct {
		err     error
		require string
		want    bool
	}{
		{unix.EPERM, "", true},
		{unix.ENOSYS, "", true},
		{fmt.Errorf("pidfd_getfd 0: %w", unix.EPERM), "0", true},
		{unix.EPERM, "1", false},
		{unix.ENOSYS, "1", false},
		{unix.EBADF, "", false},
		{unix.EACCES, "", false},
		{unix.ESRCH, "", false},
		{nil, "", false},
	} {
		if got := maySkipGetfd(c.err, c.require); got != c.want {
			t.Errorf("%v with %s=%q: skip %t, want %t", c.err, requirePidfdGetfd, c.require, got, c.want)
		}
	}
}

// The pidfd reader against a real process. The whole suite runs everywhere with heldGetfd, and
// also with the real system call unless the container's seccomp profile blocks it.
func TestPidfdFDs(t *testing.T) {
	_, ref, held := child(t)
	pidfd, err := unix.PidfdOpen(ref.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pidfd) }()

	t.Run("kernel_pidfd_getfd", func(t *testing.T) {
		dup, err := unix.PidfdGetfd(pidfd, 0, 0)
		if maySkipGetfd(err, os.Getenv(requirePidfdGetfd)) {
			t.Skipf("pidfd_getfd blocked by container seccomp; set %s=1 to require (%v)", requirePidfdGetfd, err)
		}
		if err != nil {
			t.Fatalf("pidfd_getfd: %v", err)
		}
		_ = unix.Close(dup)
		testPidfdFDs(t, ref, pidfd, unix.PidfdGetfd)
	})
	t.Run("held_descriptors", func(t *testing.T) {
		testPidfdFDs(t, ref, pidfd, heldGetfd(held))
	})
}

// testPidfdFDs requires the same result as /proc/<pid>/fd, every duplicate close-on-exec, and
// none left open whichever way the read ends.
func testPidfdFDs(t *testing.T, ref procident.ProcRef, pidfd int, getfd getfdFunc) {
	want, err := ScanInstanceFDs("/proc", ref)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(want, func(f FDInfo) bool { return f.FD == 3 && f.SocketInode != 0 }) {
		t.Fatalf("inherited socket not found: %+v", want)
	}
	before := openFDs(t)
	dups := 0
	good := pidfdFDs{
		dir:   filepath.Join("/proc", strconv.Itoa(ref.PID), "fdinfo"),
		pidfd: pidfd,
		getfd: func(pidfd, fd, flags int) (int, error) {
			dup, err := getfd(pidfd, fd, flags)
			if err == nil {
				dups++
				if fl, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil || fl&unix.FD_CLOEXEC == 0 {
					t.Errorf("duplicate is inheritable (%#x, %v)", fl, err)
				}
			}
			return dup, err
		},
		readlink: os.Readlink,
	}
	scan := func(p pidfdFDs) ([]FDInfo, error) {
		return fdSource{
			observe: func() (procident.ProcRef, error) { return procident.Observe("/proc", ref.PID) },
			exited:  func() error { return pidfdExited(pidfd) },
			pass:    p.read,
		}.scan(ref)
	}
	byFD := func(a, b FDInfo) int { return a.FD - b.FD }
	got, err := scan(good)
	slices.SortFunc(got, byFD)
	slices.SortFunc(want, byFD)
	if err != nil || !slices.Equal(got, want) || dups != len(want) {
		t.Fatalf("got %+v, %v with %d duplicates; want %+v", got, err, dups, want)
	}
	if n := openFDs(t); n != before {
		t.Errorf("success left %d descriptors open", n-before)
	}

	// failing fails getfd on descriptor 3 of the first n passes with err.
	failing := func(n int, err error) pidfdFDs {
		p := good
		p.getfd = func(pidfd, fd, flags int) (int, error) {
			if fd == 3 && n > 0 {
				n--
				return -1, err
			}
			return good.getfd(pidfd, fd, flags)
		}
		return p
	}
	badLink := good
	badLink.readlink = func(string) (string, error) { return "", unix.EACCES }
	badDir := good
	badDir.dir = filepath.Join(t.TempDir(), "closed")
	if err := os.Mkdir(badDir.dir, 0); err != nil {
		t.Fatal(err)
	}
	noDir := good
	noDir.dir = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(noDir.dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		p    pidfdFDs
		want error
	}{
		"transient churn":  {failing(maxFDScanPasses-1, unix.EBADF), nil},
		"persistent churn": {failing(100, unix.EBADF), ErrFDChurn},
		"getfd EPERM":      {failing(1, unix.EPERM), unix.EPERM},
		"getfd EACCES":     {failing(1, unix.EACCES), unix.EACCES},
		"getfd ESRCH":      {failing(1, unix.ESRCH), unix.ESRCH},
		"readlink EACCES":  {badLink, unix.EACCES},
		"fdinfo EACCES":    {badDir, unix.EACCES},
		"fdinfo ENOTDIR":   {noDir, unix.ENOTDIR}, // refused for root as well
	} {
		if os.Geteuid() == 0 && name == "fdinfo EACCES" {
			continue // root reads any directory
		}
		fds, err := scan(c.p)
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) || (fds == nil) != (c.want != nil) {
			t.Errorf("%s: %+v, %v", name, fds, err)
		}
		if n := openFDs(t); n != before {
			t.Errorf("%s left %d descriptors open", name, n-before)
		}
	}
}

// An exited child keeps its start time until it is reaped; it must not scan as a live process
// without descriptors.
func TestScanExitedProcess(t *testing.T) {
	cmd, ref, _ := child(t)
	pidfd, err := unix.PidfdOpen(ref.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pidfd) }()
	if err := pidfdExited(pidfd); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 10_000); err != nil {
		t.Fatal(err)
	}
	if now, err := procident.Observe("/proc", ref.PID); err != nil || now != ref {
		t.Fatalf("already reaped: %+v, %v", now, err)
	}
	before := openFDs(t)
	if fds, err := ScanInstanceFDs("/proc", ref); !errors.Is(err, procident.ErrIdentity) || fds != nil {
		t.Fatalf("scanned an exited process: %+v, %v", fds, err)
	}
	if n := openFDs(t); n != before {
		t.Errorf("left %d descriptors open", n-before)
	}
}

func TestReadFDDirRefusals(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if fds, err := readFDDir(dir, os.Readlink); err == nil || fds != nil {
		t.Errorf("a name that is no descriptor skipped: %v", fds)
	}
	if _, err := readFDDir(filepath.Join(dir, "gone"), os.Readlink); err == nil || errors.Is(err, errFDClosed) {
		t.Errorf("a missing table is churn: %v", err)
	}
	dir = t.TempDir()
	for _, fd := range []string{"0", "1"} {
		if err := os.Symlink("/dev/null", filepath.Join(dir, fd)); err != nil {
			t.Fatal(err)
		}
	}
	for cause, churn := range map[error]bool{unix.ENOENT: true, unix.EACCES: false, unix.EPERM: false} {
		fds, err := readFDDir(dir, func(p string) (string, error) {
			if filepath.Base(p) == "1" {
				return "", &fs.PathError{Op: "readlink", Path: p, Err: cause}
			}
			return os.Readlink(p)
		})
		if err == nil || errors.Is(err, errFDClosed) != churn || fds != nil {
			t.Errorf("%v: %v, %v", cause, fds, err)
		}
	}
}
