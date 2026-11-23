package machine

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// The command line of a capture, exactly, in the two forms: the local form hands the script
// to bash -c; the SSH form hands the wrapper one word that decodes to the same script.
func TestJournalCaptureCommandLine(t *testing.T) {
	const dest = "/data/results/job1/server-journal.log.zst"
	script := journalCaptureScript("gufo.service", "2030-05-04 10:00:00", "2030-05-04 10:00:09", dest, 1000)
	for _, frag := range []string{
		`D='/data/results/job1'; F='/data/results/job1/server-journal.log.zst'; T="$F.tmp"; `,
		`journalctl --user -u 'gufo.service' --since '2030-05-04 10:00:00' --until '2030-05-04 10:00:09' -o short-iso-precise --no-pager 2>/dev/null `,
		`| zstd -q -T1 -12 -c 2>/dev/null | head -c 1001 > "$T"`,
		`truncate -s 1000 "$T"`,
		`mv -f "$T" "$F"`,
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("the script lacks %q:\n%s", frag, script)
		}
	}
	// the journal goes into the file and nowhere else: stderr is dropped, stdout holds the result line only
	if strings.Contains(script, "cat ") || strings.Contains(script, "tee ") {
		t.Errorf("the script copies output somewhere: %s", script)
	}

	cfg := ShellConfig{Unit: "u/gufo.container", Backup: "b/gufo.container", Service: "gufo.service", Timeout: time.Second}
	local, err := newShell(cfg, func(s string) []string { return []string{"/usr/bin/bash", "-c", s} })
	if err != nil {
		t.Fatal(err)
	}
	full := local.pre + script
	if got := local.argv(full); len(got) != 3 || got[0] != "/usr/bin/bash" || got[1] != "-c" || got[2] != full {
		t.Errorf("local argv: %q", got)
	}
	ssh, err := newShell(cfg, func(s string) []string { return []string{"wrapper", RemoteCommand(s)} })
	if err != nil {
		t.Fatal(err)
	}
	got := ssh.argv(full)
	b64 := base64.StdEncoding.EncodeToString([]byte(full))
	if len(got) != 2 || got[0] != "wrapper" || got[1] != `bash -c 'eval "$(echo `+b64+` | base64 -d)"'` {
		t.Errorf("ssh argv: %q", got)
	}
	if strings.ContainsAny(got[1], "\\") || strings.Count(got[1], "'") != 2 {
		t.Errorf("the SSH word is not one plain single-quoted word: %s", got[1])
	}
}
