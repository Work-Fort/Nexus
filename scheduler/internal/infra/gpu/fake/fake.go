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
package fake

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"nexus/internal/domain"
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
	return domain.GPUDevice{ID: f.ID, Domains: f.Domains, Levels: f.Levels, PinLevel: f.PinLevel}, nil
}

func (a *Adapter) Read(context.Context) (domain.GPUClockState, error) {
	mu.Lock()
	defer mu.Unlock()
	f, err := a.load()
	if err != nil {
		return domain.GPUClockState{}, err
	}
	return domain.GPUClockState{Level: f.Level, Clocks: f.Clocks}, nil
}

func (a *Adapter) Apply(_ context.Context, set domain.GPUClockSetting) error {
	mu.Lock()
	defer mu.Unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	level := set.Effective(domain.GPUDevice{PinLevel: f.PinLevel})
	pinned := map[string]int{}
	for d, mhz := range set.Clocks {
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
	pinned := map[string]int{}
	if base.Level == f.PinLevel {
		for d, mhz := range base.Clocks {
			pinned[d] = mhz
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
	f.Level = level
	for _, d := range f.Domains {
		f.Clocks[d.Name] = d.MHz[0]
		if mhz, ok := pinned[d.Name]; ok {
			f.Clocks[d.Name] = mhz
		}
	}
	return write(a.dir, f)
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
