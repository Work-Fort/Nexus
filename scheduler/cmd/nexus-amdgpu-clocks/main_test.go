package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const addr = "0000:03:00.0"

// a table of three levels
const gpuTable = "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n"

var testUser = who{sudoUser: "kaz", uid: 1000}

// tree builds a fake sysfs under a temporary directory: one amdgpu device with the five
// files, a table of three levels each, and files that must never be touched.
func tree(t *testing.T) (root, dev string) {
	t.Helper()
	root = t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", "amdgpu"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", "snd_hda_intel"), 0o755))
	dev = addDevice(t, root, addr, "amdgpu")
	return root, dev
}

func addDevice(t *testing.T, root, a, driver string) string {
	t.Helper()
	dev := filepath.Join(root, "bus", "pci", "devices", a)
	must(t, os.MkdirAll(dev, 0o755))
	must(t, os.Symlink(filepath.Join(root, "bus", "pci", "drivers", driver), filepath.Join(dev, "driver")))
	write(t, filepath.Join(dev, levelFile), "auto\n")
	for name, tab := range map[string]string{
		"pp_dpm_sclk":       "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n",
		"pp_dpm_mclk":       "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n",
		"pp_dpm_fclk":       "0: 400Mhz *\n1: 1000Mhz\n2: 1600Mhz\n",
		"pp_dpm_socclk":     "0: 600Mhz *\n1: 900Mhz\n2: 1200Mhz\n",
		"pp_od_clk_voltage": "OD_SCLK:\n0: 600Mhz\n",
		"power1_cap":        "100000000\n",
	} {
		write(t, filepath.Join(dev, name), tab)
	}
	return dev
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(text), 0o644))
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}

type result struct {
	code        int
	out, errOut string
	journal     string
}

// memJournal records the log lines; from the failFrom-th call on (1-based, 0 never) it fails.
type memJournal struct {
	buf      bytes.Buffer
	calls    int
	failFrom int
}

func (m *memJournal) Notice(msg string) error {
	m.calls++
	if m.failFrom > 0 && m.calls >= m.failFrom {
		return errors.New("journal write failed")
	}
	m.buf.WriteString(msg + "\n")
	return nil
}

func do(root string, args ...string) result {
	m := &memJournal{}
	return doJ(root, m, m, args...)
}

// doJ runs with the given journal; m is the memJournal whose lines are reported (may be nil).
func doJ(root string, j journal, m *memJournal, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(root, args, &out, &errOut, j, testUser)
	r := result{code: code, out: out.String(), errOut: errOut.String()}
	if m != nil {
		r.journal = m.buf.String()
	}
	return r
}

func TestSetAcceptsEveryAllowedFileAndValue(t *testing.T) {
	root, dev := tree(t)
	for _, level := range []string{"auto", "manual", "high", "low", "profile_peak"} {
		t.Run("level "+level, func(t *testing.T) {
			if r := do(root, "set", levelFile, level); r.code != 0 {
				t.Fatalf("%d %s", r.code, r.errOut)
			}
			if got := read(t, filepath.Join(dev, levelFile)); got != level+"\n" {
				t.Errorf("level file holds %q", got)
			}
		})
	}
	for _, f := range []string{"pp_dpm_sclk", "pp_dpm_mclk", "pp_dpm_fclk", "pp_dpm_socclk"} {
		for value, want := range map[string]string{"1": "1\n", "0 2": "0 2\n", "2,1": "2 1\n", "0, 1": "0 1\n"} {
			t.Run(f+" "+value, func(t *testing.T) {
				// the fake file is a plain file that the write replaces; sysfs keeps listing its levels
				write(t, filepath.Join(dev, f), gpuTable)
				if r := do(root, "set", f, value); r.code != 0 {
					t.Fatalf("%d %s", r.code, r.errOut)
				}
				if got := read(t, filepath.Join(dev, f)); got != want {
					t.Errorf("the file holds %q, want %q", got, want)
				}
			})
		}
	}
	// with the address, which only selects
	if r := do(root, "set", addr, levelFile, "manual"); r.code != 0 {
		t.Fatalf("with an address: %d %s", r.code, r.errOut)
	}
}

func TestRefusals(t *testing.T) {
	root, dev := tree(t)
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, outside, "0: 1Mhz\n")
	// a clock file that is a symlink to somewhere else
	must(t, os.Remove(filepath.Join(dev, "pp_dpm_fclk")))
	must(t, os.Symlink(outside, filepath.Join(dev, "pp_dpm_fclk")))
	// a clock file that is a symlink to another file inside the device's own directory
	must(t, os.MkdirAll(filepath.Join(dev, "hwmon", "hwmon1"), 0o755))
	write(t, filepath.Join(dev, "hwmon", "hwmon1", "power1_cap"), "0: 1Mhz\n1: 2Mhz\n")
	must(t, os.Remove(filepath.Join(dev, "pp_dpm_socclk")))
	must(t, os.Symlink("hwmon/hwmon1/power1_cap", filepath.Join(dev, "pp_dpm_socclk")))
	// a second device whose driver is not amdgpu
	addDevice(t, root, "0000:04:00.0", "snd_hda_intel")

	cases := []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"wrong verb", []string{"get", levelFile, "auto"}},
		{"set too few", []string{"set", levelFile}},
		{"set too many", []string{"set", levelFile, "auto", "x"}},
		{"restore with a file", []string{"restore", levelFile}},
		{"show with a value", []string{"show", levelFile, "auto"}},
		{"power limit file", []string{"set", "power1_cap", "1"}},
		{"overdrive file", []string{"set", "pp_od_clk_voltage", "r"}},
		{"traversal in the file", []string{"set", "../../../../etc/passwd", "1"}},
		{"traversal to a sibling", []string{"set", "hwmon/hwmon1/power1_cap", "1"}},
		{"absolute file", []string{"set", "/etc/passwd", "1"}},
		{"path as the first argument", []string{"set", "../" + addr, levelFile, "auto"}},
		{"upper-case address", []string{"set", "0000:03:00.A", levelFile, "auto"}},
		{"address without function", []string{"set", "0000:03:00", levelFile, "auto"}},
		{"function 8", []string{"set", "0000:03:00.8", levelFile, "auto"}},
		{"address that is not scanned", []string{"set", "0000:09:00.0", levelFile, "auto"}},
		{"address of a device that is not amdgpu", []string{"set", "0000:04:00.0", levelFile, "auto"}},
		{"restore of a device that is not amdgpu", []string{"restore", "0000:04:00.0"}},
		{"show of a device that is not amdgpu", []string{"show", "0000:04:00.0"}},
		{"symlink out of the device", []string{"set", "pp_dpm_fclk", "0"}},
		{"bad level", []string{"set", levelFile, "turbo"}},
		{"level with a newline", []string{"set", levelFile, "auto\nmanual"}},
		{"empty level", []string{"set", levelFile, ""}},
		{"empty mask", []string{"set", "pp_dpm_sclk", ""}},
		{"separators only", []string{"set", "pp_dpm_sclk", " , "}},
		{"index out of range", []string{"set", "pp_dpm_sclk", "16"}},
		{"index not listed", []string{"set", "pp_dpm_sclk", "3"}},
		{"negative index", []string{"set", "pp_dpm_sclk", "-1"}},
		{"not a number", []string{"set", "pp_dpm_sclk", "a"}},
		{"duplicate index", []string{"set", "pp_dpm_sclk", "1 1"}},
		{"hex index", []string{"set", "pp_dpm_sclk", "0x1"}},
		{"three digit index", []string{"set", "pp_dpm_sclk", "001"}},
		{"file that is a link to a sibling file", []string{"set", "pp_dpm_socclk", "1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := read(t, filepath.Join(dev, "pp_dpm_sclk"))
			r := do(root, c.args...)
			if r.code != 2 {
				t.Errorf("exit %d (%q), want 2", r.code, r.errOut)
			}
			if !strings.Contains(r.errOut, "nexus-amdgpu-clocks") {
				t.Errorf("message %q", r.errOut)
			}
			if r.journal != "" {
				t.Errorf("a refused request was logged as a write: %q", r.journal)
			}
			if read(t, filepath.Join(dev, "pp_dpm_sclk")) != before {
				t.Errorf("a file changed")
			}
		})
	}
	if got := read(t, filepath.Join(dev, "hwmon", "hwmon1", "power1_cap")); got != "0: 1Mhz\n1: 2Mhz\n" {
		t.Errorf("the sibling file was written: %q", got)
	}
	if got := read(t, outside); got != "0: 1Mhz\n" {
		t.Errorf("the file outside the device was written: %q", got)
	}
	for f, want := range map[string]string{"power1_cap": "100000000\n", "pp_od_clk_voltage": "OD_SCLK:\n0: 600Mhz\n"} {
		if got := read(t, filepath.Join(dev, f)); got != want {
			t.Errorf("%s was written: %q", f, got)
		}
	}
}

// The device is the helper's own choice: a scan for amdgpu devices with a clock table.
func TestDeviceSelection(t *testing.T) {
	root, _ := tree(t)
	// no address, several devices: refused
	second := addDevice(t, root, "0000:44:00.0", "amdgpu")
	if r := do(root, "show"); r.code != 2 || !strings.Contains(r.errOut, "several") {
		t.Errorf("two devices, no address: %d %q", r.code, r.errOut)
	}
	// an address selects among the scanned
	r := do(root, "show", "0000:44:00.0")
	if r.code != 0 || !strings.Contains(r.out, `"device": "0000:44:00.0"`) {
		t.Errorf("select the second: %d %q %q", r.code, r.out, r.errOut)
	}
	if r := do(root, "set", "0000:44:00.0", "pp_dpm_mclk", "2"); r.code != 0 || read(t, filepath.Join(second, "pp_dpm_mclk")) != "2\n" {
		t.Errorf("a write to the second device: %d %q", r.code, r.errOut)
	}
	// an amdgpu-driven device without a clock table is not a candidate
	must(t, os.Remove(filepath.Join(second, "pp_dpm_sclk")))
	if r := do(root, "show", "0000:44:00.0"); r.code != 2 {
		t.Errorf("a device without pp_dpm_sclk was selected: %d", r.code)
	}
	if r := do(root, "show"); r.code != 0 || !strings.Contains(r.out, addr) {
		t.Errorf("the one left: %d %q", r.code, r.errOut)
	}
	// none at all
	empty := t.TempDir()
	if r := do(empty, "show"); r.code != 2 || !strings.Contains(r.errOut, "no amdgpu") {
		t.Errorf("no device: %d %q", r.code, r.errOut)
	}
}

func TestRestore(t *testing.T) {
	root, dev := tree(t)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	r := do(root, "restore")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.errOut)
	}
	if got := read(t, filepath.Join(dev, levelFile)); got != "auto\n" {
		t.Errorf("level %q", got)
	}
	for f, want := range map[string]string{"pp_dpm_sclk": "0 1 2\n", "pp_dpm_mclk": "0 1 2\n", "pp_dpm_fclk": "0 1 2\n", "pp_dpm_socclk": "0 1 2\n"} {
		if got := read(t, filepath.Join(dev, f)); got != want {
			t.Errorf("%s: %q", f, got)
		}
	}
	// the order: manual, the four full masks, auto; each logged once
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(r.journal), "\n") {
		if strings.Contains(l, "phase=intent") {
			lines = append(lines, l)
		}
	}
	wantOrder := []string{"file=" + levelFile + ` old="manual" new="manual"`, "file=pp_dpm_sclk", "file=pp_dpm_mclk", "file=pp_dpm_fclk", "file=pp_dpm_socclk", "file=" + levelFile + ` old="manual" new="auto"`}
	if len(lines) != len(wantOrder) {
		t.Fatalf("journal:\n%s", r.journal)
	}
	for i, w := range wantOrder {
		if !strings.Contains(lines[i], w) {
			t.Errorf("write %d: %q does not contain %q", i+1, lines[i], w)
		}
	}
	// a level file that stays "manual" after the writes is a failed restore (exit 3)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	must(t, os.Chmod(filepath.Join(dev, levelFile), 0o444))
	if os.Geteuid() != 0 {
		if r := do(root, "restore"); r.code != 3 {
			t.Errorf("a restore that cannot write the level: %d %q", r.code, r.errOut)
		}
	}
}

func TestShow(t *testing.T) {
	root, _ := tree(t)
	r := do(root, "show")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.errOut)
	}
	var doc struct {
		Device string `json:"device"`
		Level  string `json:"level"`
		Clocks map[string][]struct {
			Index  int  `json:"index"`
			MHz    int  `json:"mhz"`
			Active bool `json:"active"`
		} `json:"clocks"`
	}
	must(t, json.Unmarshal([]byte(r.out), &doc))
	if doc.Device != addr || doc.Level != "auto" || len(doc.Clocks) != 4 {
		t.Fatalf("%+v", doc)
	}
	if m := doc.Clocks["mclk"]; len(m) != 3 || m[1].MHz != 800 || !m[1].Active || m[0].Active {
		t.Errorf("mclk %+v", m)
	}
	if r.journal != "" {
		t.Errorf("show wrote the journal: %q", r.journal)
	}
}

// Every write is logged with the file, the old and the new value and the user; a refusal is not.
func TestEveryWriteIsLogged(t *testing.T) {
	root, _ := tree(t)
	r := do(root, "set", "pp_dpm_mclk", "2")
	if r.code != 0 {
		t.Fatal(r.errOut)
	}
	for _, want := range []string{"device=" + addr, "file=pp_dpm_mclk", `old="active 1"`, `new="2"`, "result=ok", "user_uid=1000", "sudo_user=kaz"} {
		if !strings.Contains(r.journal, want) {
			t.Errorf("the journal lacks %q: %s", want, r.journal)
		}
	}
	r = do(root, "set", levelFile, "manual")
	if !strings.Contains(r.journal, `old="auto" new="manual"`) {
		t.Errorf("level write: %s", r.journal)
	}
}

func TestWriteFailureHasItsOwnStatusAndIsLogged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only file")
	}
	root, dev := tree(t)
	must(t, os.Chmod(filepath.Join(dev, "pp_dpm_mclk"), 0o444))
	r := do(root, "set", "pp_dpm_mclk", "1")
	if r.code != 3 || !strings.Contains(r.errOut, "write failed") || !strings.Contains(r.journal, "result=failed") {
		t.Errorf("exit %d %q %q", r.code, r.errOut, r.journal)
	}
}

// The root is a constant, nothing in the environment moves it, and the helper starts no
// program, reads no flag and reads no variable but SUDO_USER (for the log).
func TestNoEnvironmentTrust(t *testing.T) {
	if sysRoot != "/sys" {
		t.Fatalf("sysRoot = %q", sysRoot)
	}
	src, err := os.ReadFile("main.go")
	must(t, err)
	text := string(src)
	for _, banned := range []string{"os/exec", "os.LookupEnv", "os.Environ", "flag.", "exec.Command", "os.ReadFile(os.Args", "viper", "koanf", "yaml"} {
		if strings.Contains(text, banned) {
			t.Errorf("main.go uses %s", banned)
		}
	}
	if n := strings.Count(text, "os.Getenv("); n != 1 || !strings.Contains(text, `os.Getenv("SUDO_USER")`) {
		t.Errorf("main.go reads %d variables; only SUDO_USER, for the log, is allowed", n)
	}
	// the user name in a log line cannot forge another line
	if got := logSafe("kaz\nresult=ok"); strings.ContainsAny(got, "\n= ") {
		t.Errorf("logSafe: %q", got)
	}
}

// The index written is the canonical one, never the token as typed.
func TestIndicesAreWrittenCanonically(t *testing.T) {
	root, dev := tree(t)
	if r := do(root, "set", "pp_dpm_sclk", "01, 2"); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.errOut)
	}
	if got := read(t, filepath.Join(dev, "pp_dpm_sclk")); got != "1 2\n" {
		t.Errorf("the file holds %q, want %q", got, "1 2\n")
	}
	if !strings.Contains(do(root, "set", "pp_dpm_mclk", "02").journal, `new="2"`) {
		t.Error("the log shows a non-canonical value")
	}
}

// With no journal, or a journal that fails, set and restore write nothing; show still works.
func TestNoWriteWithoutTheJournal(t *testing.T) {
	cases := []struct {
		name string
		j    func() (journal, *memJournal)
	}{
		{"journal unavailable", func() (journal, *memJournal) { return nil, nil }},
		{"the intent cannot be logged", func() (journal, *memJournal) { m := &memJournal{failFrom: 1}; return m, m }},
	}
	for _, c := range cases {
		for _, args := range [][]string{{"set", "pp_dpm_mclk", "2"}, {"set", levelFile, "manual"}, {"restore"}} {
			t.Run(c.name+" "+strings.Join(args, " "), func(t *testing.T) {
				root, dev := tree(t)
				before := map[string]string{}
				for _, f := range []string{levelFile, "pp_dpm_sclk", "pp_dpm_mclk", "pp_dpm_fclk", "pp_dpm_socclk"} {
					before[f] = read(t, filepath.Join(dev, f))
				}
				j, m := c.j()
				r := doJ(root, j, m, args...)
				if r.code != 3 {
					t.Errorf("exit %d (%q), want 3", r.code, r.errOut)
				}
				for f, want := range before {
					if got := read(t, filepath.Join(dev, f)); got != want {
						t.Errorf("%s was written: %q", f, got)
					}
				}
			})
		}
	}
	root, _ := tree(t)
	if r := doJ(root, nil, nil, "show"); r.code != 0 {
		t.Errorf("show without a journal: %d %q", r.code, r.errOut)
	}
}

// The intent is logged before the write is made.
func TestIntentIsLoggedBeforeTheWrite(t *testing.T) {
	root, dev := tree(t)
	var seen string
	j := journalFunc(func(msg string) error {
		if strings.Contains(msg, "phase=intent") {
			seen = read(t, filepath.Join(dev, "pp_dpm_mclk"))
		}
		return nil
	})
	if r := doJ(root, j, nil, "set", "pp_dpm_mclk", "2"); r.code != 0 {
		t.Fatal(r.errOut)
	}
	if seen != "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n" {
		t.Errorf("the file had already changed when the intent was logged: %q", seen)
	}
}

type journalFunc func(string) error

func (f journalFunc) Notice(m string) error { return f(m) }

// restore does not stop at a failed step: auto is still written and the status is 3.
func TestRestoreContinuesAfterAFailedStep(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only file")
	}
	root, dev := tree(t)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	must(t, os.Chmod(filepath.Join(dev, "pp_dpm_mclk"), 0o444))
	r := do(root, "restore")
	if r.code != 3 {
		t.Errorf("exit %d (%q), want 3", r.code, r.errOut)
	}
	if got := read(t, filepath.Join(dev, levelFile)); got != "auto\n" {
		t.Errorf("auto was not written after the failed mask: %q", got)
	}
	for _, f := range []string{"pp_dpm_fclk", "pp_dpm_socclk"} {
		if got := read(t, filepath.Join(dev, f)); got != "0 1 2\n" {
			t.Errorf("%s was not restored after the failed step: %q", f, got)
		}
	}
	if !strings.Contains(r.journal, "result=failed") {
		t.Errorf("the failure is not in the journal: %s", r.journal)
	}
}

// The syslog tag is a constant; argv[0] cannot reach it.
func TestJournalTagDoesNotDependOnArgv0(t *testing.T) {
	old := os.Args[0]
	defer func() { os.Args[0] = old }()
	os.Args[0] = "/tmp/evil\nforged: record"
	var tag string
	var prio syslog.Priority
	_, err := openJournal(func(p syslog.Priority, tg string) (journal, error) {
		prio, tag = p, tg
		return &memJournal{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if tag != "nexus-amdgpu-clocks" || prio != syslog.LOG_NOTICE|syslog.LOG_AUTH {
		t.Errorf("tag %q priority %v", tag, prio)
	}
	src, _ := os.ReadFile("main.go")
	for _, banned := range []string{"NewLogger", "os.Args[0]"} {
		if strings.Contains(string(src), banned) {
			t.Errorf("main.go uses %s", banned)
		}
	}
}

// A panic ends as status 3, not as the refused status 2.
func TestPanicIsNotARefusal(t *testing.T) {
	var errOut bytes.Buffer
	if code := guarded(&errOut, func() int { panic("boom") }); code != 3 {
		t.Errorf("exit %d, want 3", code)
	}
	if code := guarded(io.Discard, func() int { return 0 }); code != 0 {
		t.Errorf("exit %d, want 0", code)
	}
}

// snapshotTree reads every file of the device, to see that nothing changed.
func snapshotTree(t *testing.T, dev string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dev)
	must(t, err)
	for _, e := range entries {
		if e.Type().IsRegular() {
			out[e.Name()] = read(t, filepath.Join(dev, e.Name()))
		}
	}
	return out
}

func TestRestoreSkipWritesNothingForTheSkippedClocks(t *testing.T) {
	for _, withAddr := range []bool{false, true} {
		root, dev := tree(t)
		write(t, filepath.Join(dev, levelFile), "manual\n")
		args := []string{"restore"}
		if withAddr {
			args = append(args, addr)
		}
		r := do(root, append(args, "--skip", "sclk,mclk")...)
		if r.code != 0 {
			t.Fatalf("%d %s", r.code, r.errOut)
		}
		if got := read(t, filepath.Join(dev, levelFile)); got != "auto\n" {
			t.Errorf("level %q", got)
		}
		for f, want := range map[string]string{"pp_dpm_sclk": gpuTable, "pp_dpm_mclk": "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n", "pp_dpm_fclk": "0 1 2\n", "pp_dpm_socclk": "0 1 2\n"} {
			if got := read(t, filepath.Join(dev, f)); got != want {
				t.Errorf("%s: %q, want %q", f, got, want)
			}
		}
		var intents []string
		skips := 0
		firstWrite := -1
		for i, l := range strings.Split(strings.TrimSpace(r.journal), "\n") {
			switch {
			case strings.Contains(l, "phase=intent"):
				intents = append(intents, l)
				if firstWrite < 0 {
					firstWrite = i
				}
			case strings.Contains(l, "restore: sclk skipped as asked"), strings.Contains(l, "restore: mclk skipped as asked"):
				skips++
				if firstWrite >= 0 {
					t.Errorf("a skip is logged after a write:\n%s", r.journal)
				}
			}
		}
		if skips != 2 || len(intents) != 4 { // manual, fclk, socclk, auto
			t.Errorf("journal (%d skips, %d writes):\n%s", skips, len(intents), r.journal)
		}
		for _, l := range intents {
			if strings.Contains(l, "pp_dpm_sclk") || strings.Contains(l, "pp_dpm_mclk") {
				t.Errorf("a skipped clock was written: %s", l)
			}
		}
	}
}

func TestRestoreSkipFailedWriteStillExits3(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes read-only files")
	}
	root, dev := tree(t)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	must(t, os.Chmod(filepath.Join(dev, "pp_dpm_fclk"), 0o444))
	if r := do(root, "restore", "--skip", "sclk,mclk"); r.code != 3 {
		t.Errorf("a failed write of an unskipped clock: %d %q", r.code, r.errOut)
	}
}

func TestRestoreSkipIsStrictlyValidated(t *testing.T) {
	cases := map[string][]string{
		"unknown clock":             {"restore", "--skip", "gfx"},
		"prefix of a clock":         {"restore", "--skip", "scl"},
		"clock with a suffix":       {"restore", "--skip", "sclkx"},
		"upper case":                {"restore", "--skip", "SCLK"},
		"a path":                    {"restore", "--skip", "../pp_dpm_sclk"},
		"a file name":               {"restore", "--skip", "pp_dpm_sclk"},
		"duplicate":                 {"restore", "--skip", "sclk,sclk"},
		"empty item":                {"restore", "--skip", "sclk,,mclk"},
		"trailing comma":            {"restore", "--skip", "sclk,"},
		"leading comma":             {"restore", "--skip", ",sclk"},
		"empty list":                {"restore", "--skip", ""},
		"space in the list":         {"restore", "--skip", "sclk, mclk"},
		"given twice":               {"restore", "--skip", "sclk", "--skip", "mclk"},
		"no value":                  {"restore", "--skip"},
		"no value after an address": {"restore", addr, "--skip"},
		"before the address":        {"restore", "--skip", "sclk", addr},
		"address as the value":      {"restore", "--skip", addr},
		"another flag":              {"restore", "--force"},
		"another flag with skip":    {"restore", "--skip", "sclk", "--force"},
		"equals form":               {"restore", "--skip=sclk"},
		"single dash":               {"restore", "-skip", "sclk"},
		"bad address with skip":     {"restore", "0000:03:00", "--skip", "sclk"},
		"set takes no skip":         {"set", "--skip", "sclk", levelFile, "auto"},
		"show takes no skip":        {"show", "--skip", "sclk"},
		"cyrillic lookalike":        {"restore", "--skip", "\u0455clk"},
		"newline in the value":      {"restore", "--skip", "sclk\nmclk"},
		"trailing newline":          {"restore", "--skip", "sclk\n"},
		"very long value":           {"restore", "--skip", strings.Repeat("sclk,", 5000) + "sclk"},
		"very long name":            {"restore", "--skip", strings.Repeat("a", 100000)},
		"bare double dash":          {"restore", "--"},
		"double dash then skip":     {"restore", "--", "--skip", "sclk"},
		"trailing argument":         {"restore", "--skip", "sclk", "extra"},
		"trailing argument, addr":   {"restore", addr, "--skip", "sclk", "extra"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			root, dev := tree(t)
			write(t, filepath.Join(dev, levelFile), "manual\n")
			before := snapshotTree(t, dev)
			r := do(root, args...)
			if r.code != 2 {
				t.Errorf("exit %d, want 2 (%q)", r.code, r.errOut)
			}
			if strings.Contains(r.journal, "phase=") || strings.Contains(r.journal, "skipped") {
				t.Errorf("something was logged:\n%s", r.journal)
			}
			after := snapshotTree(t, dev)
			for f, v := range before {
				if after[f] != v {
					t.Errorf("%s changed to %q", f, after[f])
				}
			}
		})
	}
}

func TestRestoreSkipAllClocksStillWritesTheLevel(t *testing.T) {
	root, dev := tree(t)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	before := snapshotTree(t, dev)
	r := do(root, "restore", "--skip", "sclk,mclk,fclk,socclk")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.errOut)
	}
	after := snapshotTree(t, dev)
	for f, v := range before {
		if f != levelFile && after[f] != v {
			t.Errorf("%s changed to %q", f, after[f])
		}
	}
	if after[levelFile] != "auto\n" {
		t.Errorf("level %q", after[levelFile])
	}
	var writes []string
	for _, l := range strings.Split(strings.TrimSpace(r.journal), "\n") {
		if strings.Contains(l, "phase=intent") {
			writes = append(writes, l)
		}
	}
	if len(writes) != 2 || !strings.Contains(writes[0], `new="manual"`) || !strings.Contains(writes[1], `new="auto"`) {
		t.Errorf("writes:\n%s", strings.Join(writes, "\n"))
	}
}

func TestRestoreSkipNeedsTheJournal(t *testing.T) {
	root, dev := tree(t)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	before := snapshotTree(t, dev)
	if r := doJ(root, nil, nil, "restore", "--skip", "sclk"); r.code != 3 {
		t.Errorf("exit %d, want 3", r.code)
	}
	m := &memJournal{failFrom: 1}
	if r := doJ(root, m, m, "restore", "--skip", "sclk"); r.code != 3 {
		t.Errorf("exit %d, want 3", r.code)
	}
	for f, v := range before {
		if got := read(t, filepath.Join(dev, f)); got != v {
			t.Errorf("%s changed", f)
		}
	}
}

func TestRestoreSkipJournalFailingOnTheSecondSkipWritesNothing(t *testing.T) {
	root, dev := tree(t)
	write(t, filepath.Join(dev, levelFile), "manual\n")
	before := snapshotTree(t, dev)
	m := &memJournal{failFrom: 2}
	if r := doJ(root, m, m, "restore", "--skip", "sclk,mclk"); r.code != 3 {
		t.Errorf("exit %d, want 3 (%q)", r.code, r.errOut)
	}
	after := snapshotTree(t, dev)
	for f, v := range before {
		if after[f] != v {
			t.Errorf("%s changed to %q", f, after[f])
		}
	}
	if strings.Contains(m.buf.String(), "phase=") {
		t.Errorf("a write was logged:\n%s", m.buf.String())
	}
}
