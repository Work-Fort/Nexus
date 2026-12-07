// Package fake is a GPU clocks adapter over a directory, for tests and for the end-to-end
// stub machine (gpu_clocks.driver fake). It models a device with named clock domains; a pinned
// domain runs at the lowest clock asked for, and a free domain at its lowest level.
//
// The directory holds:
//
//	device.json     {"id","levels","pin_level","domains":[{"name","mhz":[..]}],"level","clocks":{domain: MHz}}
//	calls.log       one line per call: "apply <level> <domain>=<mhz,..> ...", "restore <level> ..."
//	fail            a call whose text starts with a line of this file fails (an ErrGPUApply)
//	ignore          a file that exists: calls are logged and change nothing (clocks that do not follow)
//	unavailable     a file whose text is the reason the device is unavailable
//	fixed           clock names, one per line (or space separated): described as not settable, as a
//	                machine's fixed_domains are; a pin of one is refused and no write names it
//	ramp            a number N: after a write, the next N reads still show the clocks as they were
//	                before it (the device takes time to reach them, as a clock stepping one level at
//	                a time does); the level shows at once
//	refuse          clock names: a write that would name one (a pin of it, or any write to automatic
//	                levels, which the helper's restore makes for every clock) sets the level and the
//	                other clocks, leaves the refused clock as it was, and fails (an ErrGPUApply), as
//	                the root helper exits 3 when the driver refuses a mask
package fake

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

type file struct {
	ID       string             `json:"id"`
	Levels   []string           `json:"levels"`
	PinLevel string             `json:"pin_level"`
	Domains  []domain.GPUDomain `json:"domains"`
	Level    string             `json:"level"`
	Clocks   map[string]int     `json:"clocks"`
}

var mu sync.Mutex

// Adapter is the fake device.
type Adapter struct{ dir string }

var _ domain.GPUClocker = (*Adapter)(nil)

// New returns the fake over dir.
func New(dir string) *Adapter { return &Adapter{dir: dir} }

// Set writes a device into dir: the level it starts at and its domains, each at its lowest MHz.
func Set(dir, level string, domains []domain.GPUDomain) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f := file{ID: "fake-0", Levels: []string{"auto", "manual", "high", "low"}, PinLevel: "manual", Domains: domains, Level: level, Clocks: map[string]int{}}
	for _, d := range domains {
		f.Clocks[d.Name] = d.MHz[0]
	}
	return write(dir, f)
}

// Calls returns the calls a fake saw, one line each.
func Calls(dir string) []string {
	b, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func write(dir string, f file) error {
	b, _ := json.Marshal(f)
	return os.WriteFile(filepath.Join(dir, "device.json"), b, 0o600)
}

func (a *Adapter) load() (file, error) {
	if b, err := os.ReadFile(filepath.Join(a.dir, "unavailable")); err == nil {
		return file{}, &domain.GPUUnavailable{Reason: strings.TrimSpace(string(b))}
	}
	b, err := os.ReadFile(filepath.Join(a.dir, "device.json"))
	if err != nil {
		return file{}, &domain.GPUUnavailable{Reason: "no_device"}
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return file{}, &domain.GPUUnavailable{Reason: "unreadable"}
	}
	return f, nil
}

func (a *Adapter) Describe(context.Context) (domain.GPUDevice, error) {
	mu.Lock()
	defer mu.Unlock()
	f, err := a.load()
	if err != nil {
		return domain.GPUDevice{}, err
	}
	fixed := a.names("fixed")
	doms := make([]domain.GPUDomain, len(f.Domains))
	for i, d := range f.Domains {
		doms[i] = d
		doms[i].Settable = !fixed[d.Name]
	}
	return domain.GPUDevice{ID: f.ID, Domains: doms, Levels: f.Levels, PinLevel: f.PinLevel}, nil
}

// names reads a file of clock names (one per line or space separated) in the device's dir.
func (a *Adapter) names(file string) map[string]bool {
	out := map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(a.dir, file)); err == nil {
		for _, n := range strings.Fields(string(b)) {
			out[n] = true
		}
	}
	return out
}

func (a *Adapter) Read(context.Context) (domain.GPUClockState, error) {
	mu.Lock()
	defer mu.Unlock()
	f, err := a.load()
	if err != nil {
		return domain.GPUClockState{}, err
	}
	if p, ok := a.pending(); ok && p.Reads > 0 {
		p.Reads--
		a.savePending(p)
		return domain.GPUClockState{Level: f.Level, Clocks: p.Clocks}, nil
	}
	return domain.GPUClockState{Level: f.Level, Clocks: f.Clocks}, nil
}

// ramp is a write that the clocks have not caught up with: Reads more reads show Clocks.
type ramp struct {
	Reads  int            `json:"reads"`
	Clocks map[string]int `json:"clocks"`
}

func (a *Adapter) pending() (ramp, bool) {
	b, err := os.ReadFile(filepath.Join(a.dir, "ramp.json"))
	if err != nil {
		return ramp{}, false
	}
	var p ramp
	return p, json.Unmarshal(b, &p) == nil
}

func (a *Adapter) savePending(p ramp) {
	b, _ := json.Marshal(p)
	_ = os.WriteFile(filepath.Join(a.dir, "ramp.json"), b, 0o600)
}

// startRamp notes the clocks as they were, when the "ramp" file asks for a delay.
func (a *Adapter) startRamp(before map[string]int) {
	b, err := os.ReadFile(filepath.Join(a.dir, "ramp"))
	if err != nil {
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return
	}
	a.savePending(ramp{Reads: n, Clocks: before})
}

func (a *Adapter) Apply(_ context.Context, set domain.GPUClockSetting) error {
	mu.Lock()
	defer mu.Unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	level := set.Effective(domain.GPUDevice{PinLevel: f.PinLevel})
	fixed := a.names("fixed")
	pinned := map[string]int{}
	for d, mhz := range set.Clocks {
		if fixed[d] {
			return fmt.Errorf("%w: %s is not settable", domain.ErrGPUApply, d)
		}
		pinned[d] = mhz[0] // the lowest: lists are sorted
	}
	return a.change(f, "apply", level, pinned)
}

func (a *Adapter) Restore(_ context.Context, base domain.GPUClockState) error {
	mu.Lock()
	defer mu.Unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	fixed := a.names("fixed")
	pinned := map[string]int{}
	if base.Level == f.PinLevel {
		for d, mhz := range base.Clocks {
			if !fixed[d] {
				pinned[d] = mhz
			}
		}
	}
	return a.change(f, "restore", base.Level, pinned)
}

func (a *Adapter) change(f file, verb, level string, pinned map[string]int) error {
	line := verb + " " + level
	for _, d := range sortedKeys(pinned) {
		line += fmt.Sprintf(" %s=%d", d, pinned[d])
	}
	appendLine(a.dir, line)
	if b, err := os.ReadFile(filepath.Join(a.dir, "fail")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && strings.HasPrefix(line, l) {
				return fmt.Errorf("%w: the fake was told to fail", domain.ErrGPUApply)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(a.dir, "ignore")); err == nil {
		return nil
	}
	// The masks the helper writes: every clock for an automatic level (its restore), the
	// settable clocks for the pin level, none for another level.
	fixed, refuse := a.names("fixed"), a.names("refuse")
	var refused []string
	for _, d := range f.Domains {
		written := level == domain.GPULevelAuto || (level == f.PinLevel && !fixed[d.Name])
		if written && refuse[d.Name] {
			refused = append(refused, d.Name)
		}
	}
	f.Level = level
	before := map[string]int{}
	for k, v := range f.Clocks {
		before[k] = v
	}
	for _, d := range f.Domains {
		if contains(refused, d.Name) {
			continue // the driver refused its mask: the clock stays as it was
		}
		f.Clocks[d.Name] = d.MHz[0]
		if mhz, ok := pinned[d.Name]; ok {
			f.Clocks[d.Name] = mhz
		}
	}
	if err := write(a.dir, f); err != nil {
		return err
	}
	a.startRamp(before)
	if len(refused) > 0 {
		return fmt.Errorf("%w: the fake refused %s", domain.ErrGPUApply, strings.Join(refused, ", "))
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func appendLine(dir, line string) {
	fh, err := os.OpenFile(filepath.Join(dir, "calls.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = fh.WriteString(line + "\n")
		_ = fh.Close()
	}
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
