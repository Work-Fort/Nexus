package client

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestPauseLine(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 1, 5, h, m, 0, 0, time.Local) }
	est := 3900.0
	for _, c := range []struct {
		name string
		p    *domain.PausePending
		want string
	}{
		{"none", nil, ""},
		{"unit with an id", &domain.PausePending{Server: "yield", PauseRequestedAt: at(10, 42), Wait: "unit", Step: "01-a", CurrentTask: "t7", CurrentTaskStartedAt: ptr(at(9, 58)), Done: 6, Total: 36, Unit: "tasks"},
			"Pausing (yield) since 10:42, 1 h 12 min · waiting for task t7 started 09:58 (6 of 36 done) · use pause-job --now to stop it now"},
		{"unit without an id and an estimate", &domain.PausePending{Server: "hold", PauseRequestedAt: at(10, 42), Wait: "unit", CurrentTaskStartedAt: ptr(at(10, 0)), Done: 4, Total: 36, Unit: "spans", TaskSecondsEstimate: &est},
			"Pausing (hold) since 10:42, 1 h 12 min · waiting for span 5 of 36 started 10:00 · estimate: units took about 1 h 5 min each so far · use pause-job --now to stop it now"},
		{"step", &domain.PausePending{Server: "yield", PauseRequestedAt: at(10, 42), Wait: "step", CurrentTask: "02-run", CurrentTaskStartedAt: ptr(at(9, 0))},
			"Pausing (yield) since 10:42, 1 h 12 min · waiting for step 02-run to end started 09:00 (its tool reports no progress) · use pause-job --now to stop it now"},
		{"tasks", &domain.PausePending{Server: "yield", PauseRequestedAt: at(10, 42), Wait: "tasks", Step: "01-a", CurrentTaskStartedAt: ptr(at(10, 42)), ForceAfterSeconds: 1800},
			"Pausing (yield) since 10:42, 1 h 12 min · waiting for the running tasks of step 01-a to finish, asked 10:42, stopped by signal after 30 min · use pause-job --now to stop it now"},
		{"install", &domain.PausePending{Server: "hold", PauseRequestedAt: at(10, 42), Wait: "install"},
			"Pausing (hold) since 10:42, 1 h 12 min · waiting for the install to finish · use pause-job --now to stop it now"},
	} {
		doc := []byte(`{}`)
		if c.p != nil {
			doc, _ = json.Marshal(map[string]any{"pause_pending": c.p})
		}
		if got := PauseLine(doc, at(11, 54)); got != c.want {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

func ptr(t time.Time) *time.Time { return &t }

func TestPauseNote(t *testing.T) {
	at := time.Date(2026, 1, 5, 10, 42, 0, 0, time.Local)
	est := 3900.0
	p := &domain.PausePending{Server: "yield", PauseRequestedAt: at, Wait: "unit", CurrentTask: "t7", Done: 6, Total: 36, Unit: "tasks", TaskSecondsEstimate: &est}
	want := "Pausing (yield) since 10:42, 1 h 12 min · waiting for task t7 (6 of 36 done)"
	if got := PauseNote(p, at.Add(72*time.Minute)); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if PauseNote(nil, at) != "" {
		t.Error("a note for no pause")
	}
}
