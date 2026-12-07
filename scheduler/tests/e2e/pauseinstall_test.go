package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pause-job while the job installs its server: the job pauses before its first step. With
// --yield the baseline is put back; with hold the variant stays and the main lane is held. Resume
// then runs the steps. A file in the fake machine holds the install until the pause is asked.
func TestPauseDuringInstall(t *testing.T) {
	for _, tc := range []struct{ name, flag, server string }{
		{"yield", "--yield", "yield"},
		{"hold", "", "hold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDaemonDir(t)
			d.Start()
			hold := filepath.Join(d.dir, "machine", "hold.install")
			must(t, os.WriteFile(hold, nil, 0o600))
			base := d.Machine("gufo.container")
			if code, out := d.API("POST", "/v1/jobs", jobDoc("pi", ram16, 0, "--spans", "2")); code != 201 {
				t.Fatalf("submit: %d %v", code, out)
			}
			d.WaitJob("pi", "installing")
			args := []string{"pause-job", "pi"}
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			out, code := d.CLI(args...)
			if code != 0 || !strings.Contains(out, "paused during install") {
				t.Fatalf("pause-job during the install: %d %s\n%s", code, out, d.Log())
			}
			must(t, os.Remove(hold))

			job := d.WaitJob("pi", "paused")
			if step0(job)["outcome"] != nil {
				t.Errorf("a step ran or was marked before the pause: %v", step0(job))
			}
			if got := job["run"].(map[string]any)["pause"].(map[string]any)["server"]; got != tc.server {
				t.Errorf("pause server %v, want %s", got, tc.server)
			}
			if tc.server == "yield" {
				d.WaitQueue("baseline restored for the yield", baselineIdle)
				if d.Machine("gufo.container") != base {
					t.Error("the yield left the variant installed")
				}
			} else {
				q := d.WaitQueue("the paused job holds the lane", func(q map[string]any) bool { return q["held_by"] == "pi" })
				if q["installed"] == "baseline" || d.Machine("gufo.container") == base {
					t.Error("the hold put the baseline back")
				}
			}

			if text, code := d.CLI("resume-job", "pi"); code != 0 {
				t.Fatalf("resume-job: %d %s", code, text)
			}
			job = d.WaitJob("pi", "done", "failed", "cancelled")
			if job["state"] != "done" || step0(job)["outcome"] != "ok" || len(job["spans"].([]any)) != 2 {
				t.Errorf("after the resume: state %v, step %v, spans %d\n%s", job["state"], step0(job), len(job["spans"].([]any)), d.Log())
			}
		})
	}
}
