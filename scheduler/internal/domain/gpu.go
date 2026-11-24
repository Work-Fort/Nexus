package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// GPU clocks. A job or a step can pin a GPU's clocks for its run. Nothing here names a
// vendor, a driver or a file: the clock domains (what is clocked: "sclk", "mclk", ...), their
// MHz levels and the performance levels a device supports are data that the device's adapter
// describes (GPUClockReader.Describe), and a request is checked against that description.
// The adapters under internal/infra/gpu map the generic rules to their mechanism.

// GPULevelAuto is the performance level word that means "the device's own automatic clocks".
// A job writes it as "auto".
const GPULevelAuto = "auto"

// Limits of a request.
const (
	// MaxGPUMHz bounds a requested clock; GPUSettleMax bounds the settle time in seconds.
	MaxGPUMHz    = 10000
	GPUSettleMax = 60
	// GPUVerifyMax bounds gpu_clocks.verify_seconds.
	GPUVerifyMax = 120
	// GPUMaxLevels is the most MHz values a request lists for one domain.
	GPUMaxLevels = 16
)

// Codes of a step that did not run because the GPU clocks could not be set as asked, and
// of the halt when they could not be put back.
const (
	CodeGPUApply    = "gpu_clocks_apply"
	CodeGPUMismatch = "gpu_clocks_mismatch"
	CodeGPURestore  = "gpu_clocks_restore"
)

// Sentinels of the GPU clocks; adapters wrap them with %w.
var (
	// ErrGPUUnavailable: no usable device or no way to set its clocks (see GPUUnavailable).
	ErrGPUUnavailable = errors.New("gpu clocks unavailable")
	// ErrGPUClockMismatch: the device does not show the clocks that were asked for.
	ErrGPUClockMismatch = errors.New("gpu clocks differ from what was asked")
	// ErrGPUApply: the clocks could not be written.
	ErrGPUApply = errors.New("gpu clocks could not be set")
)

// GPUUnavailable says why the clocks cannot be used. Reason is a short id: disabled,
// no_device, several_devices, device_not_supported, bad_device, helper_missing, sudo_denied,
// unreadable. It is an ErrGPUUnavailable.
type GPUUnavailable struct{ Reason string }

func (e *GPUUnavailable) Error() string { return "gpu clocks unavailable: " + e.Reason }
func (e *GPUUnavailable) Unwrap() error { return ErrGPUUnavailable }

// GPUDomain is one clock of the device and the MHz levels it can run at, lowest first.
type GPUDomain struct {
	Name string `json:"name"`
	MHz  []int  `json:"mhz"`
	// Settable: nexus may set this clock. A fixed clock (not settable) is only read: it is
	// never pinned, and no write names it. The adapter says which, from the machine's config.
	Settable bool `json:"settable"`
}

// GPUDevice describes what a device offers. Domains are in the order they are shown.
type GPUDevice struct {
	ID      string      `json:"id"`
	Domains []GPUDomain `json:"domains"`
	// Levels are the performance levels the device supports, GPULevelAuto among them.
	Levels []string `json:"levels"`
	// PinLevel is the level a device must be in for its clocks to be pinned: asking for any
	// clock implies it.
	PinLevel string `json:"pin_level"`
}

// Domain finds a clock domain by name.
func (d GPUDevice) Domain(name string) (GPUDomain, bool) {
	for _, dom := range d.Domains {
		if dom.Name == name {
			return dom, true
		}
	}
	return GPUDomain{}, false
}

// DomainNames lists the domains' names in order.
func (d GPUDevice) DomainNames() []string {
	out := make([]string, len(d.Domains))
	for i, dom := range d.Domains {
		out[i] = dom.Name
	}
	return out
}

// SettableNames lists the names of the domains nexus may set, in order.
func (d GPUDevice) SettableNames() []string {
	var out []string
	for _, dom := range d.Domains {
		if dom.Settable {
			out = append(out, dom.Name)
		}
	}
	return out
}

// FixedNames lists the names of the device's clocks nexus may not set, in order.
func (d GPUDevice) FixedNames() []string {
	var out []string
	for _, dom := range d.Domains {
		if !dom.Settable {
			out = append(out, dom.Name)
		}
	}
	return out
}

// settable reports whether the device has the domain and nexus may set it.
func (d GPUDevice) settable(name string) bool {
	dom, ok := d.Domain(name)
	return ok && dom.Settable
}

// Offered lists a domain's levels as text, for messages: "400, 800, 1000".
func (g GPUDomain) Offered() string {
	if len(g.MHz) == 0 {
		return "none"
	}
	s := make([]string, len(g.MHz))
	for i, v := range g.MHz {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ", ")
}

// GPUClockState is what a device shows now: its performance level and the MHz each domain
// runs at.
type GPUClockState struct {
	Level  string         `json:"level"`
	Clocks map[string]int `json:"clocks,omitempty"`
}

// GPUClockSetting is the clock setting a job or a step asks for. Level is a performance
// level ("" when the request does not name one); Clocks pins the listed domains to the
// listed MHz values. A device that pins clocks needs its PinLevel, so any clock implies it,
// and a domain that is not named is left free: it may run at any of its levels.
type GPUClockSetting struct {
	Level  string
	Clocks map[string][]int
}

// Effective is the performance level the setting needs on the device.
func (g GPUClockSetting) Effective(dev GPUDevice) string {
	switch {
	case g.Level != "":
		return g.Level
	case len(g.Clocks) > 0:
		return dev.PinLevel
	}
	return GPULevelAuto
}

// Pins reports whether the setting pins any clock.
func (g GPUClockSetting) Pins() bool { return len(g.Clocks) > 0 }

// Domains lists the pinned domains' names, sorted.
func (g GPUClockSetting) Domains() []string { return sortedKeys(g.Clocks) }

// Short is the setting in a few words, for posts and displays: "auto", "fclk 1000/1600 mclk 1000".
func (g GPUClockSetting) Short() string {
	if len(g.Clocks) == 0 {
		if g.Level == "" {
			return GPULevelAuto
		}
		return g.Level
	}
	var parts []string
	for _, d := range g.Domains() {
		s := make([]string, len(g.Clocks[d]))
		for i, v := range g.Clocks[d] {
			s[i] = strconv.Itoa(v)
		}
		parts = append(parts, d+" "+strings.Join(s, "/"))
	}
	return strings.Join(parts, " ")
}

// Check validates the setting against what the device offers: the performance level is one
// it supports, clocks need its pin level, every domain exists and every MHz is one of the
// domain's levels. Each problem names the domain and, for an MHz, the levels offered.
func (g GPUClockSetting) Check(dev GPUDevice) []string {
	var problems []string
	if g.Level != "" && !contains(dev.Levels, g.Level) {
		problems = append(problems, fmt.Sprintf("performance_level: %s is not offered by this device (offered: %s)", g.Level, strings.Join(dev.Levels, ", ")))
	}
	if len(g.Clocks) > 0 && g.Level != "" && g.Level != dev.PinLevel {
		problems = append(problems, fmt.Sprintf("clocks are pinned with the performance level %s, not %s", dev.PinLevel, g.Level))
	}
	var fixed []string
	for _, name := range g.Domains() {
		if dom, ok := dev.Domain(name); ok && !dom.Settable {
			fixed = append(fixed, name)
		}
	}
	if len(fixed) > 0 {
		problems = append(problems, fmt.Sprintf("%s: not settable on this machine (settable: %s)", strings.Join(fixed, ", "), orNone(dev.SettableNames())))
	}
	for _, name := range g.Domains() {
		dom, ok := dev.Domain(name)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: this device has no such clock (offered: %s)", name, strings.Join(dev.DomainNames(), ", ")))
			continue
		}
		if !dom.Settable {
			continue // reported above, with the others
		}
		for _, mhz := range g.Clocks[name] {
			if !containsInt(dom.MHz, mhz) {
				problems = append(problems, fmt.Sprintf("%s: %d MHz is not a level of this device (offered: %s)", name, mhz, dom.Offered()))
			}
		}
	}
	return problems
}

// Verify compares what the device shows with the setting: the performance level, and every
// pinned domain running at one of its requested clocks. The message holds numbers and ids.
func (g GPUClockSetting) Verify(dev GPUDevice, st GPUClockState) error {
	if want := g.Effective(dev); st.Level != want {
		return fmt.Errorf("%w: the performance level is %s, asked for %s", ErrGPUClockMismatch, st.Level, want)
	}
	for _, name := range g.Domains() {
		if dom, ok := dev.Domain(name); ok && !dom.Settable {
			continue // a fixed clock is not verified: nexus does not set it
		}
		mhz, ok := st.Clocks[name]
		switch {
		case !ok:
			return fmt.Errorf("%w: %s shows no clock", ErrGPUClockMismatch, name)
		case !containsInt(g.Clocks[name], mhz):
			return fmt.Errorf("%w: %s runs at %d MHz, outside the clocks asked for (%v)", ErrGPUClockMismatch, name, mhz, g.Clocks[name])
		}
	}
	return nil
}

// VerifyRestore compares what the device shows with a baseline state: the level and, when
// the baseline had clocks pinned (its level is the pin level), each settable clock of it.
// A fixed clock is not compared: nexus does not set it, so it shows what it shows.
func VerifyRestore(dev GPUDevice, baseline, st GPUClockState) error {
	if st.Level != baseline.Level {
		return fmt.Errorf("%w: the performance level is %s, the baseline is %s", ErrGPUClockMismatch, st.Level, baseline.Level)
	}
	if baseline.Level != dev.PinLevel {
		return nil
	}
	for _, name := range sortedKeys(baseline.Clocks) {
		if !dev.settable(name) {
			continue
		}
		if st.Clocks[name] != baseline.Clocks[name] {
			return fmt.Errorf("%w: %s runs at %d MHz, the baseline is %d", ErrGPUClockMismatch, name, st.Clocks[name], baseline.Clocks[name])
		}
	}
	return nil
}

// orNone joins a list for a message; an empty one reads "none".
func orNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}

// The ports. A device's adapter implements both; a consumer takes the one it needs.

// GPUClockReader describes a device and reads its clocks. Neither needs privilege.
type GPUClockReader interface {
	// Describe returns what the device offers. An unusable device (none found, no way to
	// set it) is an error that is an ErrGPUUnavailable.
	Describe(ctx context.Context) (GPUDevice, error)
	// Read returns the performance level and the MHz each domain runs at now.
	Read(ctx context.Context) (GPUClockState, error)
}

// GPUClockControl sets and puts back the clocks.
type GPUClockControl interface {
	// Apply sets the clocks. The setting is checked and its level is resolved (Effective):
	// the adapter writes the level, then pins the named domains and leaves the others free.
	// A failed write is an ErrGPUApply.
	Apply(ctx context.Context, set GPUClockSetting) error
	// Restore puts back a state that Read returned earlier.
	Restore(ctx context.Context, baseline GPUClockState) error
}

// GPUClocker is both, for the composition root.
type GPUClocker interface {
	GPUClockReader
	GPUClockControl
}

// GPUApplied is what was written for a step: the level and the MHz of the pinned domains.
type GPUApplied struct {
	Level  string           `json:"level"`
	Clocks map[string][]int `json:"clocks,omitempty"`
}

// GPUStat is the least, mean and greatest clock a domain showed during a step.
type GPUStat struct {
	Min  float64 `json:"min"`
	Mean float64 `json:"mean"`
	Max  float64 `json:"max"`
}

// GPUSummary is the clocks of a step in numbers.
type GPUSummary struct {
	Clocks map[string]GPUStat `json:"clocks,omitempty"`
}

// GPURecord is what a step records about the GPU clocks: numbers and ids only.
type GPURecord struct {
	// Requested is the setting that applied to the step.
	Requested *GPUClockSetting `json:"requested,omitempty"`
	Applied   *GPUApplied      `json:"applied,omitempty"`
	Summary   *GPUSummary      `json:"summary,omitempty"`
	Samples   int              `json:"samples"`
}

// GPUSample is one line of a step's gpu_clocks.jsonl.
type GPUSample struct {
	T      float64
	TS     string
	Level  string
	Clocks map[string]int
}

// Line renders the sample as one JSON line: {"t","ts","level","clocks":{domain: MHz}}, t in
// seconds since the step started, with three decimals.
func (s GPUSample) Line() string {
	lv, _ := json.Marshal(s.Level)
	ts, _ := json.Marshal(s.TS)
	clocks := s.Clocks
	if clocks == nil {
		clocks = map[string]int{}
	}
	cj, _ := json.Marshal(clocks)
	return fmt.Sprintf(`{"t":%.3f,"ts":%s,"level":%s,"clocks":%s}`, s.T, ts, lv, cj)
}

// SummarizeGPUSamples reads a gpu_clocks.jsonl and returns the number of samples and the
// least, mean and greatest clock of each domain.
func SummarizeGPUSamples(data []byte) (int, *GPUSummary) {
	type acc struct {
		n        int
		min, max float64
		sum      float64
	}
	accs := map[string]*acc{}
	samples := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m struct {
			Clocks map[string]float64 `json:"clocks"`
		}
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		samples++
		for d, v := range m.Clocks {
			a := accs[d]
			if a == nil {
				a = &acc{min: v, max: v}
				accs[d] = a
			}
			a.n++
			a.sum += v
			a.min, a.max = min(a.min, v), max(a.max, v)
		}
	}
	if len(accs) == 0 {
		return samples, nil
	}
	out := &GPUSummary{Clocks: map[string]GPUStat{}}
	for d, a := range accs {
		out.Clocks[d] = GPUStat{Min: a.min, Mean: float64(int(a.sum/float64(a.n)*10+0.5)) / 10, Max: a.max}
	}
	return samples, out
}

// GPUQueue is the GPU clocks' part of the queue state, present when the feature is on.
type GPUQueue struct {
	// Available: the device was found and can be set. Reason says why not.
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Domains lists the device's clock domains in the order to show them.
	Domains []string `json:"domains,omitempty"`
	// Level and Clocks (MHz per domain) are what the device shows: the latest sample while
	// a step is sampled, else a reading made for the status.
	Level  string         `json:"level,omitempty"`
	Clocks map[string]int `json:"clocks,omitempty"`
	// Fixed lists the device's clocks that nexus may not set (the machine's fixed_domains):
	// a job cannot pin them. Absent when every clock can be set.
	Fixed []string `json:"fixed,omitempty"`
	// Pinned: the daemon has a clock setting applied that is not the baseline.
	Pinned bool `json:"pinned"`
	// Sampling: a step is being sampled now.
	Sampling bool `json:"sampling,omitempty"`
	// Requested is the setting of the running step.
	Requested *GPUClockSetting `json:"requested,omitempty"`
}

// GPUWants reports whether a job asks for GPU clocks anywhere: the job or any step.
func (s JobSpec) GPUWants() bool {
	if s.GPUClocks != nil {
		return true
	}
	for _, st := range s.Steps {
		if st.GPUClocks != nil {
			return true
		}
	}
	return false
}

// GPUFor returns the setting that applies to step i: the step's own, which replaces the
// job's entirely, else the job's, else nil.
func (s JobSpec) GPUFor(i int) *GPUClockSetting {
	if i >= 0 && i < len(s.Steps) && s.Steps[i].GPUClocks != nil {
		return s.Steps[i].GPUClocks
	}
	return s.GPUClocks
}

// GPUCheck validates every setting of a job against the device. Each problem names the job
// or the step.
func (s JobSpec) GPUCheck(dev GPUDevice) []string {
	var problems []string
	check := func(where string, g *GPUClockSetting) {
		if g == nil {
			return
		}
		for _, p := range g.Check(dev) {
			problems = append(problems, where+"."+p)
		}
	}
	check("gpu_clocks", s.GPUClocks)
	for i, st := range s.Steps {
		check(fmt.Sprintf("step %d gpu_clocks", i+1), st.GPUClocks)
	}
	return problems
}

// ---- the job document's form of a setting ----

var gpuDomainKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)

func (g GPUClockSetting) MarshalJSON() ([]byte, error) {
	if len(g.Clocks) == 0 && (g.Level == "" || g.Level == GPULevelAuto) {
		return []byte(`"auto"`), nil
	}
	out := map[string]any{}
	if g.Level != "" {
		out["performance_level"] = g.Level
	}
	for d, mhz := range g.Clocks {
		if len(mhz) == 1 {
			out[d] = mhz[0]
		} else {
			out[d] = mhz
		}
	}
	return json.Marshal(out)
}

func (g *GPUClockSetting) UnmarshalJSON(b []byte) error {
	v, problems := parseGPUSetting(b, "gpu_clocks")
	if len(problems) > 0 {
		return &ValidationError{Problems: problems}
	}
	*g = *v
	return nil
}

// parseGPUSetting reads a gpu_clocks value: "auto" or an object. It checks the form only;
// which domains and MHz a device offers is checked against its description (Check). what
// prefixes the problems.
func parseGPUSetting(raw json.RawMessage, what string) (*GPUClockSetting, []string) {
	bad := func(msg string) (*GPUClockSetting, []string) { return nil, []string{what + ": " + msg} }
	const form = `"auto", or an object {performance_level?, <clock>: MHz or a list of MHz, ...} with the clock names the device lists`
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s != GPULevelAuto {
			return bad(`the only string is "auto"; otherwise ` + form)
		}
		return &GPUClockSetting{Level: GPULevelAuto}, nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return bad("must be " + form)
	}
	if len(doc) == 0 {
		return bad("an empty object asks for nothing; use \"auto\" for the automatic clocks")
	}
	g := &GPUClockSetting{}
	var problems []string
	for _, k := range sortedKeys(doc) {
		v := doc[k]
		switch {
		case k == "performance_level":
			if json.Unmarshal(v, &g.Level) != nil || !gpuDomainKey.MatchString(g.Level) {
				problems = append(problems, what+".performance_level: a performance level the device offers, as a name")
			}
		case gpuDomainKey.MatchString(k):
			mhz, ok := gpuMHzList(v)
			if !ok {
				problems = append(problems, fmt.Sprintf("%s.%s: a MHz value from 1 to %d, or a list of up to %d of them", what, k, MaxGPUMHz, GPUMaxLevels))
				continue
			}
			if g.Clocks == nil {
				g.Clocks = map[string][]int{}
			}
			g.Clocks[k] = mhz
		default:
			problems = append(problems, what+": "+ctrlRE.ReplaceAllString(k, "?")+" is not a clock name (lower case letters, digits, _)")
		}
	}
	if len(problems) > 0 {
		return nil, problems
	}
	return g, nil
}

// gpuMHzList reads one MHz value or a list of them: integers, sorted, without duplicates.
func gpuMHzList(raw json.RawMessage) ([]int, bool) {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		list = []json.RawMessage{raw}
	}
	if len(list) == 0 || len(list) > GPUMaxLevels {
		return nil, false
	}
	set := map[int]bool{}
	for _, item := range list {
		n, ok := strictInt(item)
		if !ok || n < 1 || n > MaxGPUMHz {
			return nil, false
		}
		set[n] = true
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, true
}
