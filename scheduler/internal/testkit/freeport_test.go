package testkit

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// FreePort's ports lie below the kernel's ephemeral range, where no outgoing connection or
// port-0 listener can take them, and each is locked against other test processes.
func TestFreePortIsOutsideTheEphemeralRangeAndLocked(t *testing.T) {
	lo, hi := portRange()
	seen := map[int]bool{}
	for range 20 {
		p := FreePort(t)
		if p < lo || p >= hi {
			t.Fatalf("port %d outside [%d, %d)", p, lo, hi)
		}
		if seen[p] {
			t.Fatalf("port %d handed out twice", p)
		}
		seen[p] = true
		// another open file description stands for another test process: it cannot take the lock
		f, err := os.Open(filepath.Join(os.TempDir(), "nexus-testkit-ports", strconv.Itoa(p)))
		if err != nil {
			t.Fatal(err)
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		_ = f.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("port %d: a second lock got %v, want EWOULDBLOCK", p, err)
		}
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		t.Logf("ephemeral range %q; test ports [%d, %d)", b, lo, hi)
	}
}
