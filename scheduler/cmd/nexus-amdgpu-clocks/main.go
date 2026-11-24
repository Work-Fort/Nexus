// Command nexus-amdgpu-clocks is the one privileged piece of nexus's GPU clock feature
// on AMD GPUs: a small root helper that writes five amdgpu sysfs files, and nothing else.
//
//	nexus-amdgpu-clocks set [<pci-address>] <file> <value>
//	nexus-amdgpu-clocks restore [<pci-address>] [--skip <clock>[,<clock>...]]
//	nexus-amdgpu-clocks show [<pci-address>]
//
// The device is always the helper's own choice: it scans /sys/bus/pci/devices for devices
// driven by amdgpu that have a pp_dpm_sclk table. A PCI address argument may only select one
// of those; it is refused if it is not one. Without an address exactly one device must be
// found. No argument is ever a path.
//
// set writes one file: power_dpm_force_performance_level (auto, manual, high, low or
// profile_peak) or pp_dpm_sclk, pp_dpm_mclk, pp_dpm_fclk, pp_dpm_socclk (distinct level
// indices that file lists now, separated by spaces or commas). restore returns the device to
// the performance level auto with all levels of every clock allowed, except any named by
// --skip: manual, then the full mask to each pp_dpm_* file, then auto, read back. The clocks
// named by --skip (each one of sclk, mclk, fclk, socclk, exactly, no duplicate, no empty item)
// are neither read nor written, for a machine whose driver refuses writes to them; one journal
// line per skipped clock is written before the first write. --skip is the only flag, it may be
// given once, only after the address (if any), and needs its value; anything else is refused.
// show reads, and prints JSON: the device, the level and each clock's levels with the active
// one marked.
//
// It never writes power limits, pp_od_clk_voltage, pp_power_profile_mode, hwmon files or
// firmware. It trusts nothing from its environment: the sysfs root is the constant below, it
// ignores PATH and every other variable (the invoking user, SUDO_USER, is only logged), runs
// no other program and reads no configuration. Every write is logged to the system journal
// under a fixed tag, before it is made (file, old value, new value, user) and again with its
// result. If the journal cannot be opened or written, set and restore write nothing.
//
// Install it root-owned (mode 0755, not writable by the user it serves) and allow only its
// path in sudoers. Exit status: 0 done, 2 usage error or the request was refused, 3 a write
// failed or restore could not be verified.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// sysRoot is where sysfs is mounted. It is fixed at build time; only the tests call run
// with another root.
const sysRoot = "/sys"

// Exit statuses.
const (
	exitOK      = 0
	exitRefused = 2
	exitWrite   = 3
)

var (
	pciRE   = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	indexRE = regexp.MustCompile(`^[0-9]{1,2}$`)
	// a line of a pp_dpm_* file: "1: 1000Mhz *"
	levelLineRE = regexp.MustCompile(`^\s*([0-9]{1,2}):\s*([0-9]{1,6})\s*[Mm][Hh][Zz]\s*(\*)?\s*$`)
)

const levelFile = "power_dpm_force_performance_level"

// clockNames are the clock domains, in the order restore writes them.
var clockNames = []string{"sclk", "mclk", "fclk", "socclk"}

func clockFile(name string) string { return "pp_dpm_" + name }

func isClockFile(f string) bool {
	for _, n := range clockNames {
		if f == clockFile(n) {
			return true
		}
	}
	return false
}

var performanceLevels = map[string]bool{"auto": true, "manual": true, "high": true, "low": true, "profile_peak": true}

// who is the invoking user, for the log only.
type who struct {
	sudoUser string
	uid      int
}

// logTag is the syslog tag. It is a constant: argv[0] is chosen by the caller and must never
// reach the journal.
const logTag = "nexus-amdgpu-clocks"

// journal is where writes are recorded; *syslog.Writer is one.
type journal interface{ Notice(msg string) error }

// openJournal dials the journal with the fixed tag.
func openJournal(dial func(p syslog.Priority, tag string) (journal, error)) (journal, error) {
	return dial(syslog.LOG_NOTICE|syslog.LOG_AUTH, logTag)
}

func syslogDial(p syslog.Priority, tag string) (journal, error) {
	w, err := syslog.New(p, tag)
	if err != nil {
		return nil, err
	}
	return w, nil
}

// guarded runs f; a panic ends as exit status 3, never as the "refused" status 2.
func guarded(errOut io.Writer, f func() int) (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(errOut, "nexus-amdgpu-clocks: internal error")
			code = exitWrite
		}
	}()
	return f()
}

func main() {
	// SUDO_USER is read for the log line and for nothing else.
	w := who{sudoUser: logSafe(os.Getenv("SUDO_USER")), uid: os.Getuid()}
	jnl, err := openJournal(syslogDial)
	if err != nil {
		fmt.Fprintln(os.Stderr, "nexus-amdgpu-clocks: warning: the system journal is not available; set and restore will not write")
		jnl = nil
	}
	os.Exit(guarded(os.Stderr, func() int { return run(sysRoot, os.Args[1:], os.Stdout, os.Stderr, jnl, w) }))
}

// logSafe keeps a name to characters that cannot forge a log line.
func logSafe(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			sb.WriteRune(r)
		}
	}
	if sb.Len() > 64 {
		return sb.String()[:64]
	}
	return sb.String()
}

// refuse reports a refused request and returns its exit status.
func refuse(errOut io.Writer, why string) int {
	fmt.Fprintln(errOut, "nexus-amdgpu-clocks: refused:", why)
	return exitRefused
}

func usage(errOut io.Writer) int {
	fmt.Fprintln(errOut, "usage: nexus-amdgpu-clocks set [<pci-address>] <file> <value> | restore [<pci-address>] [--skip <clock>[,<clock>...]] | show [<pci-address>]")
	return exitRefused
}

// run does one request against the sysfs tree at root.
func run(root string, args []string, out, errOut io.Writer, jnl journal, user who) int {
	if len(args) == 0 {
		return usage(errOut)
	}
	verb, rest := args[0], args[1:]
	// an optional leading address; everything after it is the verb's own arguments
	addr := ""
	if len(rest) > 0 && looksLikeAddress(rest[0]) {
		addr, rest = rest[0], rest[1:]
	}
	var skip map[string]bool
	switch {
	case verb == "set" && len(rest) == 2:
	case verb == "show" && len(rest) == 0:
	case verb == "restore" && len(rest) == 0:
	case verb == "restore" && len(rest) == 2 && rest[0] == "--skip":
		var why string
		if skip, why = parseSkip(rest[1]); why != "" {
			return refuse(errOut, why)
		}
	default:
		return usage(errOut)
	}
	if addr != "" && !pciRE.MatchString(addr) {
		return refuse(errOut, "bad PCI address")
	}
	dev, why := selectDevice(root, addr)
	if why != "" {
		return refuse(errOut, why)
	}
	switch verb {
	case "set":
		return doSet(dev, rest[0], rest[1], errOut, jnl, user)
	case "restore":
		return doRestore(dev, skip, errOut, jnl, user)
	}
	return doShow(dev, out, errOut)
}

// parseSkip reads the value of --skip: clock names separated by commas, each exactly one of
// clockNames, none twice, none empty. It compares whole strings only.
func parseSkip(list string) (map[string]bool, string) {
	skip := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		known := false
		for _, n := range clockNames {
			if item == n {
				known = true
			}
		}
		switch {
		case item == "":
			return nil, "--skip: an empty clock name"
		case !known:
			return nil, "--skip: not a clock this helper writes (sclk, mclk, fclk, socclk)"
		case skip[item]:
			return nil, "--skip: a clock is given twice"
		}
		skip[item] = true
	}
	return skip, ""
}

// looksLikeAddress: the first argument after the verb is an address (and not a file name) when
// it has the shape of one, valid or not, so that a bad address is refused as such.
func looksLikeAddress(s string) bool {
	return strings.Contains(s, ":") && !strings.Contains(s, "/") || pciRE.MatchString(s)
}

// device is one scanned amdgpu device: its address and its real directory.
type device struct {
	addr string
	dir  string // the resolved directory; every file used is checked to be inside it
}

// scan lists the devices driven by amdgpu that have a pp_dpm_sclk table, by address.
func scan(root string) []device {
	base := filepath.Join(root, "bus", "pci", "devices")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []device
	for _, e := range entries {
		if !pciRE.MatchString(e.Name()) {
			continue
		}
		link := filepath.Join(base, e.Name())
		real, err := filepath.EvalSymlinks(link)
		if err != nil {
			continue
		}
		drv, err := filepath.EvalSymlinks(filepath.Join(link, "driver"))
		if err != nil || filepath.Base(drv) != "amdgpu" {
			continue
		}
		d := device{addr: e.Name(), dir: real}
		if _, err := d.file(clockFile("sclk")); err != nil {
			continue
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr < out[j].addr })
	return out
}

// selectDevice picks from the scan: the one named, which must be among them, or the only one.
func selectDevice(root, addr string) (device, string) {
	found := scan(root)
	if addr != "" {
		for _, d := range found {
			if d.addr == addr {
				return d, ""
			}
		}
		return device{}, "that address is not an amdgpu device with clock tables"
	}
	switch len(found) {
	case 0:
		return device{}, "no amdgpu device with clock tables was found"
	case 1:
		return found[0], ""
	}
	return device{}, "several amdgpu devices were found; name one by its PCI address"
}

// file resolves a file of the device and checks that it is a regular file that, once resolved,
// is exactly the device directory's own file of that name: a symbolic link may neither leave
// the directory nor point at another file inside it.
func (d device) file(name string) (string, error) {
	target, err := filepath.EvalSymlinks(filepath.Join(d.dir, name))
	if err != nil {
		return "", fmt.Errorf("the device has no such file")
	}
	if target != filepath.Join(d.dir, name) {
		return "", fmt.Errorf("the file is not the device's own file of that name")
	}
	if st, err := os.Stat(target); err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	return target, nil
}

func doSet(d device, file, value string, errOut io.Writer, jnl journal, user who) int {
	if file != levelFile && !isClockFile(file) {
		return refuse(errOut, "not a file this helper writes")
	}
	target, err := d.file(file)
	if err != nil {
		return refuse(errOut, err.Error())
	}
	text, bad := checkValue(file, value, target)
	if bad != "" {
		return refuse(errOut, bad)
	}
	return put(d, file, target, text, errOut, jnl, user)
}

// put writes one allowlisted file. The intent (file, old value, new value, user) is logged
// before the write and the result after it; when the intent cannot be logged nothing is written.
func put(d device, file, target, text string, errOut io.Writer, jnl journal, user who) int {
	if jnl == nil {
		fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the system journal is not available; nothing was written")
		return exitWrite
	}
	old := describe(file, target)
	who := fmt.Sprintf("user_uid=%d sudo_user=%s", user.uid, user.sudoUser)
	if err := jnl.Notice(fmt.Sprintf("nexus-amdgpu-clocks: phase=intent device=%s file=%s old=%q new=%q %s",
		d.addr, file, old, text, who)); err != nil {
		fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the intent could not be logged; nothing was written")
		return exitWrite
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_TRUNC, 0)
	var werr error
	if err == nil {
		_, werr = f.WriteString(text + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
	} else {
		werr = err
	}
	result := "ok"
	if werr != nil {
		result = "failed"
	}
	lerr := jnl.Notice(fmt.Sprintf("nexus-amdgpu-clocks: phase=result device=%s file=%s new=%q result=%s %s",
		d.addr, file, text, result, who))
	if werr != nil {
		fmt.Fprintln(errOut, "nexus-amdgpu-clocks: write failed")
		return exitWrite
	}
	if lerr != nil {
		fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the result could not be logged")
		return exitWrite
	}
	return exitOK
}

// describe is a file's present value for the log: the level, or the active levels of a table.
func describe(file, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unreadable"
	}
	if file == levelFile {
		return strings.TrimSpace(string(b))
	}
	var act []string
	for _, l := range parseTable(string(b)) {
		if l.Active {
			act = append(act, strconv.Itoa(l.Index))
		}
	}
	return "active " + strings.Join(act, " ")
}

// doRestore: manual, the full mask of every clock, then auto; the level is read back. A step
// that fails does not stop the others: the final auto write and the read-back are always
// attempted, and any failure makes the status 3. A clock in skip is neither read nor written;
// the journal says so, once per clock, before the first write.
func doRestore(d device, skip map[string]bool, errOut io.Writer, jnl journal, user who) int {
	lvl, err := d.file(levelFile)
	if err != nil {
		return refuse(errOut, err.Error())
	}
	type step struct{ file, target, text string }
	failed := false
	steps := []step{{levelFile, lvl, "manual"}}
	for _, n := range clockNames {
		if skip[n] {
			if jnl == nil {
				fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the system journal is not available; nothing was written")
				return exitWrite
			}
			if err := jnl.Notice(fmt.Sprintf("nexus-amdgpu-clocks: restore: %s skipped as asked device=%s user_uid=%d sudo_user=%s",
				n, d.addr, user.uid, user.sudoUser)); err != nil {
				fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the skip could not be logged; nothing was written")
				return exitWrite
			}
			continue
		}
		target, err := d.file(clockFile(n))
		if err != nil {
			continue // a device without that clock
		}
		b, err := os.ReadFile(target)
		if err != nil {
			fmt.Fprintln(errOut, "nexus-amdgpu-clocks: a clock table cannot be read")
			failed = true
			continue
		}
		var idx []string
		for _, l := range parseTable(string(b)) {
			idx = append(idx, strconv.Itoa(l.Index))
		}
		if len(idx) > 0 {
			steps = append(steps, step{clockFile(n), target, strings.Join(idx, " ")})
		}
	}
	steps = append(steps, step{levelFile, lvl, "auto"})
	for _, s := range steps {
		if code := put(d, s.file, s.target, s.text, errOut, jnl, user); code != exitOK {
			failed = true
		}
	}
	if b, err := os.ReadFile(lvl); err != nil || strings.TrimSpace(string(b)) != "auto" {
		fmt.Fprintln(errOut, "nexus-amdgpu-clocks: restore could not be verified: the level is not auto")
		return exitWrite
	}
	if failed {
		return exitWrite
	}
	return exitOK
}

type shownLevel struct {
	Index  int  `json:"index"`
	MHz    int  `json:"mhz"`
	Active bool `json:"active,omitempty"`
}

// doShow prints the device, its level and each clock's levels, as JSON.
func doShow(d device, out, errOut io.Writer) int {
	doc := struct {
		Device string                  `json:"device"`
		Level  string                  `json:"level"`
		Clocks map[string][]shownLevel `json:"clocks"`
	}{Device: d.addr, Clocks: map[string][]shownLevel{}}
	lvl, err := d.file(levelFile)
	if err != nil {
		return refuse(errOut, err.Error())
	}
	b, err := os.ReadFile(lvl)
	if err != nil {
		return refuse(errOut, "the level cannot be read")
	}
	doc.Level = strings.TrimSpace(string(b))
	for _, n := range clockNames {
		target, err := d.file(clockFile(n))
		if err != nil {
			continue
		}
		b, err := os.ReadFile(target)
		if err != nil {
			continue
		}
		for _, l := range parseTable(string(b)) {
			doc.Clocks[n] = append(doc.Clocks[n], shownLevel{Index: l.Index, MHz: l.MHz, Active: l.Active})
		}
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", " ")
	_ = enc.Encode(doc)
	return exitOK
}

type tableLevel struct {
	Index, MHz int
	Active     bool
}

// parseTable reads the lines of a pp_dpm_* file that are levels.
func parseTable(text string) []tableLevel {
	var out []tableLevel
	for _, line := range strings.Split(text, "\n") {
		if m := levelLineRE.FindStringSubmatch(line); m != nil {
			i, _ := strconv.Atoi(m[1])
			mhz, _ := strconv.Atoi(m[2])
			out = append(out, tableLevel{Index: i, MHz: mhz, Active: m[3] == "*"})
		}
	}
	return out
}

// checkValue validates the value for the file and returns the text to write, or why not.
// path is the file itself, read to learn which levels a pp_dpm_* file lists.
func checkValue(file, value, path string) (string, string) {
	if file == levelFile {
		if !performanceLevels[value] {
			return "", "not a performance level (auto, manual, high, low, profile_peak)"
		}
		return value, ""
	}
	tokens := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' })
	if len(tokens) == 0 {
		return "", "no levels given"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "the file's levels cannot be read"
	}
	listed := map[int]bool{}
	for _, l := range parseTable(string(b)) {
		listed[l.Index] = true
	}
	seen := map[int]bool{}
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if !indexRE.MatchString(tok) {
			return "", "a level is not an index from 0 to 15"
		}
		n, _ := strconv.Atoi(tok)
		switch {
		case n > 15:
			return "", "a level is not an index from 0 to 15"
		case seen[n]:
			return "", "a level is given twice"
		case !listed[n]:
			return "", "a level is not one the file lists"
		}
		seen[n] = true
		out = append(out, strconv.Itoa(n))
	}
	return strings.Join(out, " "), ""
}
