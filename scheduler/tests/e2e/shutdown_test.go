package e2e

import (
	"net/http"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// SIGTERM while a status poll runs: the daemon ends with exit code 0 and its log shows no
// fault, panic or goroutine dump. The poll pauses between requests.
func TestSigtermWhileStatusPollsRun(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	stop := make(chan struct{})
	var poll sync.WaitGroup
	poll.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			if resp, err := http.Get("http://" + d.addr + "/v1/queue"); err == nil {
				_ = resp.Body.Close()
			}
		}
	})
	time.Sleep(100 * time.Millisecond) // a few polls are in flight
	cmd := d.cmd
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	select {
	case err := <-waited:
		if err != nil || cmd.ProcessState.ExitCode() != 0 {
			t.Errorf("daemon exit: %v (code %d)\n%s", err, cmd.ProcessState.ExitCode(), d.Log())
		}
	case <-time.After(40 * time.Second):
		t.Errorf("daemon did not stop within 40 s\n%s", d.Log())
	}
	close(stop)
	poll.Wait()
	log := d.Log()
	for _, bad := range []string{"fatal error", "SIGSEGV", "panic:", "goroutine "} {
		if strings.Contains(log, bad) {
			t.Errorf("daemon log contains %q:\n%s", bad, log)
		}
	}
	if !strings.Contains(log, "nexus daemon stopped") {
		t.Errorf("the shutdown did not finish in order:\n%s", log)
	}
	_ = d.stderr.Close()
	d.cmd = nil
}
