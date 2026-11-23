package machine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"nexus/internal/domain"
)

// The fake machine's GPU is a directory gpu/ under the fake root, laid out like the
// device's sysfs directory: power_dpm_force_performance_level and pp_dpm_sclk, pp_dpm_mclk,
// pp_dpm_fclk, pp_dpm_socclk, each in the amdgpu text format. Without the directory the
// machine has no GPU. Other files of the directory:
//
//	device         the PCI address (default 0000:03:00.0)
//	calls.log      one line per write: "<file> <value>"
//	fail_write     lines "<file> <value>" ("*" for any value): writes that fail
//	ignore_write   lines of file names: writes that are logged and do nothing (a clock that
//	               does not follow)
//	helper_missing the helper is not installed (its text is the reason)
//
// A write of a mask makes the lowest level of the mask the active one (the "*"); a write
// of the level "auto" makes the lowest level of every domain the active one.
var gpuFakeMu sync.Mutex

func (m *Fake) gpuPath(name string) string { return filepath.Join(m.root, "gpu", name) }

func (m *Fake) hasGPU() bool {
	st, err := os.Stat(m.gpuPath(""))
	return err == nil && st.IsDir()
}

func (m *Fake) GPUDevice(context.Context) (string, error) {
	if !m.hasGPU() {
		return "", &domain.GPUError{Reason: "no_device"}
	}
	b, err := os.ReadFile(m.gpuPath("device"))
	if err != nil {
		return "0000:03:00.0", nil
	}
	return strings.TrimSpace(string(b)), nil
}

func (m *Fake) GPUHelper(context.Context) error {
	if !m.hasGPU() {
		return &domain.GPUError{Reason: "no_device"}
	}
	if _, err := os.Stat(m.gpuPath("helper_missing")); err == nil {
		return &domain.GPUError{Reason: "helper_missing"}
	}
	return nil
}

func (m *Fake) GPURead(context.Context) (domain.GPUReading, error) {
	gpuFakeMu.Lock()
	defer gpuFakeMu.Unlock()
	return m.gpuRead()
}

func (m *Fake) gpuRead() (domain.GPUReading, error) {
	if !m.hasGPU() {
		return domain.GPUReading{}, &domain.GPUError{Reason: "no_device"}
	}
	r := domain.GPUReading{Tables: map[string][]domain.GPULevel{}}
	b, err := os.ReadFile(m.gpuPath(domain.GPULevelFile))
	if err != nil {
		return r, &domain.GPUError{Reason: "unreadable"}
	}
	if r.Level, err = domain.ParseGPULevel(string(b)); err != nil {
		return r, &domain.GPUError{Reason: "unreadable"}
	}
	for _, d := range domain.GPUDomains {
		b, _ := os.ReadFile(m.gpuPath(domain.GPUClockFile(d)))
		t, err := domain.ParseGPUTable(string(b))
		if err != nil {
			return r, &domain.GPUError{Reason: "unreadable"}
		}
		if len(t) > 0 {
			r.Tables[d] = t
		}
	}
	return r, nil
}

func (m *Fake) GPUWrite(_ context.Context, file, value string) error {
	gpuFakeMu.Lock()
	defer gpuFakeMu.Unlock()
	if !m.hasGPU() {
		return &domain.GPUError{Reason: "no_device"}
	}
	allowed := file == domain.GPULevelFile
	for _, d := range domain.GPUDomains {
		allowed = allowed || file == domain.GPUClockFile(d)
	}
	if !allowed {
		return fmt.Errorf("%w (not a file the helper writes)", domain.ErrMachine)
	}
	m.appendLine("gpu/calls.log", file+" "+value)
	if b, err := os.ReadFile(m.gpuPath("fail_write")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 1 && f[0] == file && (len(f) == 1 || f[1] == "*" || f[1] == value) {
				return fmt.Errorf("%w (the GPU helper failed)", domain.ErrMachine)
			}
		}
	}
	if b, err := os.ReadFile(m.gpuPath("ignore_write")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(l) == file {
				return nil
			}
		}
	}
	if file == domain.GPULevelFile {
		if err := os.WriteFile(m.gpuPath(file), []byte(value+"\n"), 0o600); err != nil {
			return fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		if value == "auto" {
			for _, d := range domain.GPUDomains {
				m.gpuActivate(d, []int{0})
			}
		}
		return nil
	}
	var idx []int
	for _, f := range strings.Fields(value) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return fmt.Errorf("%w (bad mask)", domain.ErrMachine)
		}
		idx = append(idx, n)
	}
	for _, d := range domain.GPUDomains {
		if file == domain.GPUClockFile(d) {
			m.gpuActivate(d, idx)
		}
	}
	return nil
}

// gpuActivate marks the lowest level of mask in a domain's table as the active one.
func (m *Fake) gpuActivate(d string, mask []int) {
	b, _ := os.ReadFile(m.gpuPath(domain.GPUClockFile(d)))
	t, err := domain.ParseGPUTable(string(b))
	if err != nil || len(t) == 0 {
		return
	}
	pick := -1
	for _, l := range t {
		for _, i := range mask {
			if l.Index == i && (pick < 0 || l.Index < pick) {
				pick = l.Index
			}
		}
	}
	if pick < 0 {
		return
	}
	var sb strings.Builder
	for _, l := range t {
		fmt.Fprintf(&sb, "%d: %dMhz", l.Index, l.MHz)
		if l.Index == pick {
			sb.WriteString(" *")
		}
		sb.WriteString("\n")
	}
	_ = os.WriteFile(m.gpuPath(domain.GPUClockFile(d)), []byte(sb.String()), 0o600)
}

// SetFakeGPU writes a fake GPU's files into dir/gpu: the level and the levels of each
// domain, the first of each active. It is for tests and for the end-to-end stub machine.
func SetFakeGPU(dir, level string, tables map[string][]int) error {
	g := filepath.Join(dir, "gpu")
	if err := os.MkdirAll(g, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(g, domain.GPULevelFile), []byte(level+"\n"), 0o600); err != nil {
		return err
	}
	for d, mhz := range tables {
		var sb strings.Builder
		for i, v := range mhz {
			fmt.Fprintf(&sb, "%d: %dMhz", i, v)
			if i == 0 {
				sb.WriteString(" *")
			}
			sb.WriteString("\n")
		}
		if err := os.WriteFile(filepath.Join(g, domain.GPUClockFile(d)), []byte(sb.String()), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// GPUCalls returns the writes a fake machine saw, one "<file> <value>" per element.
func GPUCalls(dir string) []string {
	b, _ := os.ReadFile(filepath.Join(dir, "gpu", "calls.log"))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}
