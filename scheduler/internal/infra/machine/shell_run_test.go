package machine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A command's failure is reported by what happened: a quick non-zero exit by its status, a
// command that ran past its deadline as a timeout. (A cancel used to make every failure read
// as a timeout.)
func TestRunReportsAFailureByWhatHappened(t *testing.T) {
	m, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("a quick non-zero exit is its code, not a timeout", func(t *testing.T) {
		start := time.Now()
		_, err := m.run(context.Background(), "exit 3", 0)
		if !errors.Is(err, domain.ErrMachine) || !strings.Contains(err.Error(), "(exit 3)") {
			t.Errorf("err = %v, want the exit status 3", err)
		}
		if strings.Contains(err.Error(), "timeout") {
			t.Errorf("err %q says timeout", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("a quick exit took %v", time.Since(start))
		}
	})
	t.Run("a command past its deadline is a timeout", func(t *testing.T) {
		// three attempts, each of them past the deadline, with a pause between
		_, err := m.run(context.Background(), "sleep 5", 100*time.Millisecond)
		if !errors.Is(err, domain.ErrMachine) || !strings.Contains(err.Error(), "(timeout)") {
			t.Errorf("err = %v, want a timeout", err)
		}
	})
}
