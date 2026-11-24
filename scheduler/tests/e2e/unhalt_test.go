package e2e

import (
	"strings"
	"testing"
)

// Unhalt answers with what the runner does first, over REST and on the command line. Nothing
// is halted here, so the answer says so.
func TestUnhaltAnswersWithItsMessage(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, out := d.API("POST", "/v1/queue/unhalt", ""); code != 200 || out["message"] != "nothing was halted" {
		t.Errorf("REST unhalt: %d %v", code, out)
	}
	text, code := d.CLI("unhalt")
	if code != 0 || !strings.Contains(text, "halt flag cleared") || !strings.Contains(text, "nothing was halted") {
		t.Errorf("unhalt: %d %s", code, text)
	}
}
