// SPDX-License-Identifier: Apache-2.0

// Command nexus-amdgpu-clocks is a standalone privileged plugin helper for AMD
// GPU clock control with Nexus (gpu_clocks.driver: external). It reads and writes
// only five allowlisted amdgpu sysfs files, confined to a scanned amdgpu PCI
// device directory, and records every write to syslog before and after execution.
//
// Nexus external GPU plugin verbs:
//
//	nexus-amdgpu-clocks describe [--device <pci>] [--fixed <c1,c2>]
//	nexus-amdgpu-clocks read     [--device <pci>] [--fixed <c1,c2>]
//	nexus-amdgpu-clocks apply    [--device <pci>] [--fixed <c1,c2>] [--level <lvl>] [--clock <dom>=<m1,m2> ...]
//	nexus-amdgpu-clocks restore  [--device <pci>] [--fixed <c1,c2>] [--level <lvl>] [--clock <dom>=<mhz> ...]
//
// Legacy / operator diagnostic verbs:
//
//	nexus-amdgpu-clocks set     [<pci-address>] <file> <value>
//	nexus-amdgpu-clocks restore [<pci-address>] [--skip <clock>[,<clock>...]]
//	nexus-amdgpu-clocks show    [<pci-address>]
//	nexus-amdgpu-clocks --version
//
// Install root-owned (mode 0755, not writable by unprivileged users) and allow
// only its exact path in sudoers. Exit status: 0 ok, 2 usage/refused, 3 write/verify error.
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

// Version is set at build time via ldflags.
var Version = "dev"

// sysRoot is fixed at compile time; only unit tests inject a temporary root.
const sysRoot = "/sys"

const (
	exitOK      = 0
	exitRefused = 2
	exitWrite   = 3
)

const (
	levelFile = "power_dpm_force_performance_level"
	pinLevel  = "manual"
	logTag    = "nexus-amdgpu-clocks"
)

var (
	pciRE       = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	indexRE     = regexp.MustCompile(`^[0-9]{1,2}$`)
	levelValRE  = regexp.MustCompile(`^[a-z0-9_.-]{1,32}$`)
	levelLineRE = regexp.MustCompile(`^\s*([0-9]{1,2}):\s*([0-9]{1,6})\s*[Mm][Hh][Zz]\s*(\*)?\s*$`)
)

// clockNames are the amdgpu clock domains in write/display order.
var clockNames = []string{"sclk", "mclk", "fclk", "socclk"}

var performanceLevels = map[string]bool{
	"auto":         true,
	"manual":       true,
	"high":         true,
	"low":          true,
	"profile_peak": true,
}

var levelOrder = []string{"auto", "manual", "high", "low", "profile_peak"}

func clockFile(name string) string { return "pp_dpm_" + name }

func isClockDomain(name string) bool {
	for _, n := range clockNames {
		if n == name {
			return true
		}
	}
	return false
}

func isClockFile(f string) bool {
	for _, n := range clockNames {
		if f == clockFile(n) {
			return true
		}
	}
	return false
}

type who struct {
	sudoUser string
	uid      int
}

type journal interface {
	Notice(msg string) error
}

func openJournal(dial func(p syslog.Priority, tag string) (journal, error)) (journal, error) {
	return dial(syslog.LOG_NOTICE|syslog.LOG_AUTH, logTag)
}

func syslogDial(p syslog.Priority, tag string) (journal, error) {
	return syslog.New(p, tag)
}

func guarded(errOut io.Writer, f func() int) (code int) {
	defer func() {
		if r := recover(); r != nil {
			_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: internal error")
			code = exitWrite
		}
	}()
	return f()
}

func main() {
	w := who{sudoUser: logSafe(os.Getenv("SUDO_USER")), uid: os.Getuid()}
	jnl, err := openJournal(syslogDial)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "nexus-amdgpu-clocks: warning: the system journal is not available; set, apply, and restore will not write")
		jnl = nil
	}
	os.Exit(guarded(os.Stderr, func() int {
		return run(sysRoot, os.Args[1:], os.Stdout, os.Stderr, jnl, w)
	}))
}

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

func refuse(errOut io.Writer, why string) int {
	_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: refused:", why)
	return exitRefused
}

func usage(errOut io.Writer) int {
	_, _ = fmt.Fprintln(errOut, "usage: nexus-amdgpu-clocks <describe|read|apply|restore|set|show|--version> [flags]")
	return exitRefused
}

func run(root string, args []string, out, errOut io.Writer, jnl journal, user who) int {
	if len(args) == 0 {
		return usage(errOut)
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "--version", "-version":
		if len(rest) != 0 {
			return usage(errOut)
		}
		_, _ = fmt.Fprintf(out, "nexus-amdgpu-clocks %s\n", Version)
		return exitOK
	case "describe":
		return handleDescribe(root, rest, out, errOut)
	case "read":
		return handleRead(root, rest, out, errOut)
	case "apply":
		return handleApply(root, rest, errOut, jnl, user)
	case "restore":
		return handleRestore(root, rest, errOut, jnl, user)
	case "set", "show":
		return handleLegacy(root, verb, rest, out, errOut, jnl, user)
	default:
		return usage(errOut)
	}
}

type pluginFlags struct {
	device string
	fixed  map[string]bool
	level  string
	clocks map[string][]int
	skip   map[string]bool // legacy --skip support on restore
}

func parsePluginFlags(args []string, allowWrite bool) (pluginFlags, string) {
	pf := pluginFlags{
		fixed:  map[string]bool{},
		clocks: map[string][]int{},
	}
	seenDevice, seenFixed, seenLevel := false, false, false
	for i := 0; i < len(args); i++ {
		if i+1 >= len(args) {
			return pf, "flag " + args[i] + " requires a value"
		}
		flag, val := args[i], args[i+1]
		i++
		switch flag {
		case "--device":
			if seenDevice {
				return pf, "duplicate --device"
			}
			if !pciRE.MatchString(val) {
				return pf, "bad PCI address"
			}
			pf.device = val
			seenDevice = true
		case "--fixed":
			if seenFixed {
				return pf, "duplicate --fixed"
			}
			m, why := parseClockList("--fixed", val)
			if why != "" {
				return pf, why
			}
			pf.fixed = m
			seenFixed = true
		case "--level":
			if !allowWrite {
				return pf, "unknown flag " + flag
			}
			if seenLevel {
				return pf, "duplicate --level"
			}
			if !performanceLevels[val] {
				return pf, "not a performance level (auto, manual, high, low, profile_peak)"
			}
			pf.level = val
			seenLevel = true
		case "--clock":
			if !allowWrite {
				return pf, "unknown flag " + flag
			}
			dom, mhzs, why := parseClockFlag(val)
			if why != "" {
				return pf, why
			}
			if _, dup := pf.clocks[dom]; dup {
				return pf, "duplicate --clock for " + dom
			}
			pf.clocks[dom] = mhzs
		default:
			return pf, "unknown flag " + flag
		}
	}
	return pf, ""
}

func parseClockList(flag, list string) (map[string]bool, string) {
	out := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		switch {
		case item == "":
			return nil, flag + ": an empty clock name"
		case !isClockDomain(item):
			return nil, flag + ": not a clock this helper handles (sclk, mclk, fclk, socclk)"
		case out[item]:
			return nil, flag + ": a clock is given twice"
		}
		out[item] = true
	}
	return out, ""
}

func parseClockFlag(spec string) (string, []int, string) {
	eq := strings.IndexByte(spec, '=')
	if eq <= 0 || eq == len(spec)-1 {
		return "", nil, "--clock must be <domain>=<mhz>[,<mhz>...]"
	}
	dom, rest := spec[:eq], spec[eq+1:]
	if !isClockDomain(dom) {
		return "", nil, "not a clock domain this helper handles (sclk, mclk, fclk, socclk)"
	}
	parts := strings.Split(rest, ",")
	seen := map[int]bool{}
	mhzs := make([]int, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v <= 0 || v > 10000 {
			return "", nil, "invalid clock frequency " + p
		}
		if seen[v] {
			return "", nil, "duplicate frequency " + p + " for " + dom
		}
		seen[v] = true
		mhzs = append(mhzs, v)
	}
	return dom, mhzs, ""
}

func emitUnavailable(out, errOut io.Writer, reason, msg string) int {
	b, _ := json.Marshal(struct {
		Unavailable string `json:"unavailable"`
	}{Unavailable: reason})
	_, _ = fmt.Fprintln(out, string(b))
	if msg != "" {
		_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks:", msg)
	}
	return exitRefused
}

func handleDescribe(root string, args []string, out, errOut io.Writer) int {
	pf, why := parsePluginFlags(args, false)
	if why != "" {
		if pf.device == "" && strings.Contains(why, "bad PCI address") {
			return emitUnavailable(out, errOut, "bad_device", why)
		}
		return refuse(errOut, why)
	}
	dev, reason, msg := selectDeviceWithReason(root, pf.device)
	if reason != "" {
		return emitUnavailable(out, errOut, reason, msg)
	}
	lvl, err := readLevel(dev)
	if err != nil || !levelValRE.MatchString(lvl) {
		return emitUnavailable(out, errOut, "unreadable", "performance level cannot be read")
	}
	type domainJSON struct {
		Name     string `json:"name"`
		MHz      []int  `json:"mhz"`
		Settable bool   `json:"settable"`
	}
	var domains []domainJSON
	for _, name := range clockNames {
		levels, ok := readClockTable(dev, name)
		if !ok || len(levels) == 0 {
			continue
		}
		mhz := make([]int, 0, len(levels))
		for _, l := range levels {
			mhz = append(mhz, l.MHz)
		}
		sort.Ints(mhz)
		domains = append(domains, domainJSON{
			Name:     name,
			MHz:      mhz,
			Settable: !pf.fixed[name],
		})
	}
	if len(domains) == 0 {
		return emitUnavailable(out, errOut, "unreadable", "no readable clock tables")
	}
	doc := struct {
		ID       string       `json:"id"`
		Domains  []domainJSON `json:"domains"`
		Levels   []string     `json:"levels"`
		PinLevel string       `json:"pin_level"`
	}{
		ID:       dev.addr,
		Domains:  domains,
		Levels:   append([]string(nil), levelOrder...),
		PinLevel: pinLevel,
	}
	enc := json.NewEncoder(out)
	_ = enc.Encode(doc)
	return exitOK
}

func handleRead(root string, args []string, out, errOut io.Writer) int {
	pf, why := parsePluginFlags(args, false)
	if why != "" {
		if strings.Contains(why, "bad PCI address") {
			return emitUnavailable(out, errOut, "bad_device", why)
		}
		return refuse(errOut, why)
	}
	dev, reason, msg := selectDeviceWithReason(root, pf.device)
	if reason != "" {
		return emitUnavailable(out, errOut, reason, msg)
	}
	lvl, err := readLevel(dev)
	if err != nil || !levelValRE.MatchString(lvl) {
		return emitUnavailable(out, errOut, "unreadable", "performance level cannot be read")
	}
	clocks := map[string]int{}
	for _, name := range clockNames {
		levels, ok := readClockTable(dev, name)
		if !ok {
			continue
		}
		for _, l := range levels {
			if l.Active {
				clocks[name] = l.MHz
			}
		}
	}
	doc := struct {
		Level  string         `json:"level"`
		Clocks map[string]int `json:"clocks,omitempty"`
	}{
		Level:  lvl,
		Clocks: clocks,
	}
	enc := json.NewEncoder(out)
	_ = enc.Encode(doc)
	return exitOK
}

func handleApply(root string, args []string, errOut io.Writer, jnl journal, user who) int {
	pf, why := parsePluginFlags(args, true)
	if why != "" {
		return refuse(errOut, why)
	}
	for dom := range pf.clocks {
		if pf.fixed[dom] {
			return refuse(errOut, dom+" is fixed and cannot be pinned")
		}
	}
	if len(pf.clocks) > 0 && pf.level != "" && pf.level != pinLevel {
		return refuse(errOut, "clocks require level "+pinLevel+", got "+pf.level)
	}
	dev, _, msg := selectDeviceWithReason(root, pf.device)
	if msg != "" {
		return refuse(errOut, msg)
	}
	effective := pf.level
	if effective == "" {
		if len(pf.clocks) > 0 {
			effective = pinLevel
		} else {
			effective = "auto"
		}
	}
	if effective == "auto" && len(pf.clocks) == 0 {
		return doRestore(dev, pf.fixed, errOut, jnl, user)
	}
	return writeClockPlan(dev, effective, pf.clocks, pf.fixed, true, errOut, jnl, user)
}

func handleRestore(root string, args []string, errOut io.Writer, jnl journal, user who) int {
	// Support both plugin flags (--device/--fixed/--level/--clock) and legacy form ([<pci>] [--skip <csv>]).
	if len(args) > 0 && strings.HasPrefix(args[0], "--") && args[0] != "--skip" {
		pf, why := parsePluginFlags(args, true)
		if why != "" {
			return refuse(errOut, why)
		}
		dev, _, msg := selectDeviceWithReason(root, pf.device)
		if msg != "" {
			return refuse(errOut, msg)
		}
		if pf.level == "" || pf.level == "auto" {
			return doRestore(dev, pf.fixed, errOut, jnl, user)
		}
		// Never write fixed clocks during baseline restore.
		for dom := range pf.fixed {
			delete(pf.clocks, dom)
		}
		return writeClockPlan(dev, pf.level, pf.clocks, pf.fixed, false, errOut, jnl, user)
	}

	addr := ""
	rest := args
	if len(rest) > 0 && looksLikeAddress(rest[0]) {
		addr, rest = rest[0], rest[1:]
	}
	var skip map[string]bool
	switch {
	case len(rest) == 0:
	case len(rest) == 2 && rest[0] == "--skip":
		var why string
		if skip, why = parseClockList("--skip", rest[1]); why != "" {
			return refuse(errOut, why)
		}
	default:
		return usage(errOut)
	}
	if addr != "" && !pciRE.MatchString(addr) {
		return refuse(errOut, "bad PCI address")
	}
	dev, _, msg := selectDeviceWithReason(root, addr)
	if msg != "" {
		return refuse(errOut, msg)
	}
	return doRestore(dev, skip, errOut, jnl, user)
}

func handleLegacy(root, verb string, args []string, out, errOut io.Writer, jnl journal, user who) int {
	addr := ""
	rest := args
	if len(rest) > 0 && looksLikeAddress(rest[0]) {
		addr, rest = rest[0], rest[1:]
	}
	switch verb {
	case "set":
		if len(rest) != 2 {
			return usage(errOut)
		}
	case "show":
		if len(rest) != 0 {
			return usage(errOut)
		}
	default:
		return usage(errOut)
	}
	if addr != "" && !pciRE.MatchString(addr) {
		return refuse(errOut, "bad PCI address")
	}
	dev, _, msg := selectDeviceWithReason(root, addr)
	if msg != "" {
		return refuse(errOut, msg)
	}
	if verb == "set" {
		return doSet(dev, rest[0], rest[1], errOut, jnl, user)
	}
	return doShow(dev, out, errOut)
}

func writeClockPlan(
	dev device,
	level string,
	pinned map[string][]int,
	fixed map[string]bool,
	fillUnpinned bool,
	errOut io.Writer,
	jnl journal,
	user who,
) int {
	lvlTarget, err := dev.file(levelFile)
	if err != nil {
		return refuse(errOut, err.Error())
	}
	type maskWrite struct {
		file, target, text string
	}
	var writes []maskWrite
	if level == pinLevel {
		for _, dom := range clockNames {
			if fixed[dom] {
				continue
			}
			want, isPinned := pinned[dom]
			if !isPinned && !fillUnpinned {
				continue
			}
			target, err := dev.file(clockFile(dom))
			if err != nil {
				if isPinned {
					return refuse(errOut, dom+": clock table unavailable")
				}
				continue
			}
			b, err := os.ReadFile(target)
			if err != nil {
				return refuse(errOut, dom+": clock table cannot be read")
			}
			levels := parseTable(string(b))
			if len(levels) == 0 {
				if isPinned {
					return refuse(errOut, dom+": clock table is empty")
				}
				continue
			}
			indices, why := resolveIndices(dom, levels, want, isPinned)
			if why != "" {
				return refuse(errOut, why)
			}
			if len(indices) > 0 {
				writes = append(writes, maskWrite{
					file:   clockFile(dom),
					target: target,
					text:   strings.Join(indices, " "),
				})
			}
		}
	}
	if code := put(dev, levelFile, lvlTarget, level, errOut, jnl, user); code != exitOK {
		return code
	}
	for _, w := range writes {
		if code := put(dev, w.file, w.target, w.text, errOut, jnl, user); code != exitOK {
			return code
		}
	}
	return exitOK
}

func resolveIndices(dom string, table []tableLevel, want []int, isPinned bool) ([]string, string) {
	if !isPinned {
		out := make([]string, 0, len(table))
		for _, l := range table {
			out = append(out, strconv.Itoa(l.Index))
		}
		return out, ""
	}
	var out []int
	seen := map[int]bool{}
	for _, mhz := range want {
		found := false
		for _, l := range table {
			if l.MHz == mhz {
				if !seen[l.Index] {
					seen[l.Index] = true
					out = append(out, l.Index)
				}
				found = true
			}
		}
		if !found {
			return nil, fmt.Sprintf("%s: %d MHz is not a level of this device", dom, mhz)
		}
	}
	sort.Ints(out)
	str := make([]string, len(out))
	for i, n := range out {
		str[i] = strconv.Itoa(n)
	}
	return str, ""
}

func readLevel(d device) (string, error) {
	lvl, err := d.file(levelFile)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(lvl)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func readClockTable(d device, name string) ([]tableLevel, bool) {
	target, err := d.file(clockFile(name))
	if err != nil {
		return nil, false
	}
	b, err := os.ReadFile(target)
	if err != nil {
		return nil, false
	}
	return parseTable(string(b)), true
}

func looksLikeAddress(s string) bool {
	return strings.Contains(s, ":") && !strings.Contains(s, "/") || pciRE.MatchString(s)
}

type device struct {
	addr string
	dir  string
}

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
		realDir, err := filepath.EvalSymlinks(link)
		if err != nil {
			continue
		}
		drv, err := filepath.EvalSymlinks(filepath.Join(link, "driver"))
		if err != nil || filepath.Base(drv) != "amdgpu" {
			continue
		}
		d := device{addr: e.Name(), dir: realDir}
		if _, err := d.file(clockFile("sclk")); err != nil {
			continue
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr < out[j].addr })
	return out
}

func selectDeviceWithReason(root, addr string) (device, string, string) {
	found := scan(root)
	if addr != "" {
		for _, d := range found {
			if d.addr == addr {
				return d, "", ""
			}
		}
		return device{}, "device_not_supported", "that address is not an amdgpu device with clock tables"
	}
	switch len(found) {
	case 0:
		return device{}, "no_device", "no amdgpu device with clock tables was found"
	case 1:
		return found[0], "", ""
	}
	return device{}, "several_devices", "several amdgpu devices were found; name one by its PCI address"
}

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

func put(d device, file, target, text string, errOut io.Writer, jnl journal, user who) int {
	if jnl == nil {
		_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the system journal is not available; nothing was written")
		return exitWrite
	}
	old := describeValue(file, target)
	actor := fmt.Sprintf("user_uid=%d sudo_user=%s", user.uid, user.sudoUser)
	if err := jnl.Notice(fmt.Sprintf("nexus-amdgpu-clocks: phase=intent device=%s file=%s old=%q new=%q %s",
		d.addr, file, old, text, actor)); err != nil {
		_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the intent could not be logged; nothing was written")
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
		d.addr, file, text, result, actor))
	if werr != nil {
		_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: write failed")
		return exitWrite
	}
	if lerr != nil {
		_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the result could not be logged")
		return exitWrite
	}
	return exitOK
}

func describeValue(file, path string) string {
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
				_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the system journal is not available; nothing was written")
				return exitWrite
			}
			if err := jnl.Notice(fmt.Sprintf("nexus-amdgpu-clocks: restore: %s skipped as asked device=%s user_uid=%d sudo_user=%s",
				n, d.addr, user.uid, user.sudoUser)); err != nil {
				_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: the skip could not be logged; nothing was written")
				return exitWrite
			}
			continue
		}
		target, err := d.file(clockFile(n))
		if err != nil {
			continue
		}
		b, err := os.ReadFile(target)
		if err != nil {
			_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: a clock table cannot be read")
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
		_, _ = fmt.Fprintln(errOut, "nexus-amdgpu-clocks: restore could not be verified: the level is not auto")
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

func doShow(d device, out, errOut io.Writer) int {
	doc := struct {
		Device string                  `json:"device"`
		Level  string                  `json:"level"`
		Clocks map[string][]shownLevel `json:"clocks"`
	}{Device: d.addr, Clocks: map[string][]shownLevel{}}
	lv, err := readLevel(d)
	if err != nil {
		return refuse(errOut, "the level cannot be read")
	}
	doc.Level = lv
	for _, n := range clockNames {
		levels, ok := readClockTable(d, n)
		if !ok {
			continue
		}
		for _, l := range levels {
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
