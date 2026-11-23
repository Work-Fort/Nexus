package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The amdgpu clock settings a job may ask for. A job can pin the GPU's clocks for a step;
// the daemon writes them through a separate root helper (cmd/nexus-gpu-clocks) and reads
// them back, and nothing else of the GPU is ever written: the files below are the whole list.

// GPU clock domains, in the order they are written and shown.
const (
	GPUSclk   = "sclk"
	GPUMclk   = "mclk"
	GPUFclk   = "fclk"
	GPUSocclk = "socclk"
)

// GPUDomains lists the clock domains.
var GPUDomains = []string{GPUSclk, GPUMclk, GPUFclk, GPUSocclk}

// GPULevelFile is the sysfs file of the performance level. GPUClockFile names the file of a
// clock domain.
const GPULevelFile = "power_dpm_force_performance_level"

// GPUClockFile returns the sysfs file that lists and masks a domain's levels.
func GPUClockFile(domain string) string { return "pp_dpm_" + domain }

// GPUPerfLevels are the performance levels a job may ask for.
var GPUPerfLevels = []string{"auto", "manual", "high", "low", "profile_peak"}

// MaxGPUMHz bounds a requested clock; GPUSettleMax bounds the settle time in seconds.
const (
	MaxGPUMHz    = 10000
	GPUSettleMax = 60
	// GPUMaxLevels is the most levels a domain's table may have (the helper allows 0..15).
	GPUMaxLevels = 16
)

// Codes of a step that did not run because the GPU clocks could not be set as asked, and
// of the halt when they could not be put back.
const (
	CodeGPUApply    = "gpu_clocks_apply"
	CodeGPUMismatch = "gpu_clocks_mismatch"
	CodeGPURestore  = "gpu_clocks_restore"
)

// GPUClocks is the clock setting a job or a step asks for. Level is the performance
// level; Clocks pins the listed domains to the listed MHz values (any clock implies the
// level "manual"). A domain not mentioned under "manual" gets all its levels.
type GPUClocks struct {
	Level  string
	Clocks map[string][]int
}

// EffectiveLevel is the performance level the setting writes.
func (g GPUClocks) EffectiveLevel() string {
	switch {
	case g.Level != "":
		return g.Level
	case len(g.Clocks) > 0:
		return "manual"
	}
	return "auto"
}

// Pins reports whether the setting pins any clock.
func (g GPUClocks) Pins() bool { return len(g.Clocks) > 0 }

// Short is the setting in a few words, for posts and displays: "auto", "mclk 1000 fclk 1700".
func (g GPUClocks) Short() string {
	if len(g.Clocks) == 0 {
		return g.EffectiveLevel()
	}
	var parts []string
	for _, d := range GPUDomains {
		if mhz := g.Clocks[d]; len(mhz) > 0 {
			s := make([]string, len(mhz))
			for i, v := range mhz {
				s[i] = strconv.Itoa(v)
			}
			parts = append(parts, d+" "+strings.Join(s, "/"))
		}
	}
	return strings.Join(parts, " ")
}

func (g GPUClocks) MarshalJSON() ([]byte, error) {
	if len(g.Clocks) == 0 && g.EffectiveLevel() == "auto" {
		return []byte(`"auto"`), nil
	}
	out := map[string]any{"performance_level": g.EffectiveLevel()}
	for _, d := range GPUDomains {
		switch mhz := g.Clocks[d]; len(mhz) {
		case 0:
		case 1:
			out[d] = mhz[0]
		default:
			out[d] = mhz
		}
	}
	return json.Marshal(out)
}

func (g *GPUClocks) UnmarshalJSON(b []byte) error {
	v, problems := parseGPUClocks(b, "gpu_clocks")
	if len(problems) > 0 {
		return &ValidationError{Problems: problems}
	}
	*g = *v
	return nil
}

// parseGPUClocks reads a gpu_clocks value: "auto" or an object. what prefixes the problems.
func parseGPUClocks(raw json.RawMessage, what string) (*GPUClocks, []string) {
	bad := func(msg string) (*GPUClocks, []string) { return nil, []string{what + ": " + msg} }
	const form = `"auto", or an object {performance_level?, sclk?, mclk?, fclk?, socclk?} (each clock a MHz value or a list of them)`
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s != "auto" {
			return bad(`the only string is "auto"; otherwise ` + form)
		}
		return &GPUClocks{Level: "auto"}, nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return bad("must be " + form)
	}
	if len(doc) == 0 {
		return bad("an empty object asks for nothing; use \"auto\" for the automatic clocks")
	}
	g := &GPUClocks{}
	var problems []string
	for _, k := range sortedKeys(doc) {
		v := doc[k]
		switch {
		case k == "performance_level":
			if json.Unmarshal(v, &g.Level) != nil || !contains(GPUPerfLevels, g.Level) {
				problems = append(problems, what+".performance_level: one of "+strings.Join(GPUPerfLevels, ", "))
			}
		case contains(GPUDomains, k):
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
			problems = append(problems, what+": unknown key "+ctrlRE.ReplaceAllString(k, "?")+" (allowed: performance_level, sclk, mclk, fclk, socclk)")
		}
	}
	if len(problems) == 0 && len(g.Clocks) > 0 && g.Level != "" && g.Level != "manual" {
		problems = append(problems, what+": clocks are pinned with the performance level manual, not "+g.Level)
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

// GPULevel is one line of a pp_dpm_* file: a level's index and clock, and whether it is the
// one the GPU runs at now.
type GPULevel struct {
	Index  int  `json:"index"`
	MHz    int  `json:"mhz"`
	Active bool `json:"active,omitempty"`
}

// GPUReading is what the device shows: the performance level and each domain's levels.
type GPUReading struct {
	Level  string
	Tables map[string][]GPULevel
}

var gpuLevelLine = regexp.MustCompile(`^\s*([0-9]{1,2}):\s*([0-9]{1,6})\s*[Mm][Hh][Zz]\s*(\*)?\s*$`)

// ParseGPUTable reads the text of a pp_dpm_* file. An empty file is an empty table.
func ParseGPUTable(text string) ([]GPULevel, error) {
	var out []GPULevel
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := gpuLevelLine.FindStringSubmatch(line)
		if m == nil {
			return nil, errors.New("a clock table line is not in the form \"N: MHz\"")
		}
		idx, _ := strconv.Atoi(m[1])
		mhz, _ := strconv.Atoi(m[2])
		out = append(out, GPULevel{Index: idx, MHz: mhz, Active: m[3] == "*"})
	}
	return out, nil
}

// ParseGPULevel reads the text of the performance level file.
func ParseGPULevel(text string) (string, error) {
	s := strings.TrimSpace(text)
	if !contains(GPUPerfLevels, s) && !regexp.MustCompile(`^[a-z_]{1,24}$`).MatchString(s) {
		return "", errors.New("the performance level is not readable")
	}
	return s, nil
}

// Active returns the clock a domain runs at now: the first level marked active.
func (r GPUReading) Active(domain string) (int, bool) {
	for _, l := range r.Tables[domain] {
		if l.Active {
			return l.MHz, true
		}
	}
	return 0, false
}

// ActiveMap returns the active MHz of every domain that shows one.
func (r GPUReading) ActiveMap() map[string]int {
	out := map[string]int{}
	for _, d := range GPUDomains {
		if mhz, ok := r.Active(d); ok {
			out[d] = mhz
		}
	}
	return out
}

// Offered lists a domain's levels as text, for messages: "400, 800, 1000".
func (r GPUReading) Offered(domain string) string {
	var s []string
	for _, l := range r.Tables[domain] {
		s = append(s, strconv.Itoa(l.MHz))
	}
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// GPUPlan is a setting turned into what is written: the level, and for "manual" the level
// indices each domain's mask holds (a domain that is not pinned holds all its levels).
type GPUPlan struct {
	Level string
	Masks map[string][]int
	// MHz are the clocks the masks stand for, per domain.
	MHz map[string][]int
}

// Plan maps the setting's MHz values to level indices of the device's tables as they are now.
// It is the check that every clock asked for is one the device offers.
func (g GPUClocks) Plan(r GPUReading) (GPUPlan, error) {
	p := GPUPlan{Level: g.EffectiveLevel()}
	if p.Level != "manual" {
		return p, nil
	}
	p.Masks, p.MHz = map[string][]int{}, map[string][]int{}
	for _, d := range GPUDomains {
		table := r.Tables[d]
		want, pinned := g.Clocks[d]
		if !pinned {
			for _, l := range table {
				p.Masks[d] = append(p.Masks[d], l.Index)
				p.MHz[d] = append(p.MHz[d], l.MHz)
			}
			continue
		}
		if len(table) == 0 {
			return p, fmt.Errorf("%s: the device lists no levels for this clock", d)
		}
		for _, mhz := range want {
			found := false
			for _, l := range table {
				if l.MHz == mhz {
					found = true
					p.Masks[d] = append(p.Masks[d], l.Index)
				}
			}
			if !found {
				return p, fmt.Errorf("%s: %d MHz is not a level of this device (offered: %s)", d, mhz, r.Offered(d))
			}
			p.MHz[d] = append(p.MHz[d], mhz)
		}
		sort.Ints(p.Masks[d])
	}
	return p, nil
}

// Verify compares what the device shows with the plan: the level, and for "manual" the clock
// of every pinned domain being one of its masked levels. The message holds numbers and ids only.
func (p GPUPlan) Verify(r GPUReading) error {
	if r.Level != p.Level {
		return fmt.Errorf("the performance level is %s, asked for %s", r.Level, p.Level)
	}
	if p.Level != "manual" {
		return nil
	}
	for _, d := range GPUDomains {
		mask := p.Masks[d]
		if len(mask) == 0 {
			continue
		}
		active := -1
		for _, l := range r.Tables[d] {
			if l.Active {
				active = l.Index
				if !containsInt(mask, l.Index) {
					return fmt.Errorf("%s runs at %d MHz, outside the levels asked for (%v)", d, l.MHz, p.MHz[d])
				}
			}
		}
		if active < 0 {
			return fmt.Errorf("%s shows no active level", d)
		}
	}
	return nil
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}

// MaskText is the value written to a pp_dpm_* file: the indices separated by spaces.
func MaskText(mask []int) string {
	s := make([]string, len(mask))
	for i, n := range mask {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, " ")
}

// GPUBaseline is what the clocks were before the daemon changed them: the performance level
// and, for "manual", the levels that were active (sysfs does not show a written mask, only
// the level in use, so that is what is put back).
type GPUBaseline struct {
	Level string           `json:"level"`
	Masks map[string][]int `json:"masks,omitempty"`
}

// BaselineOf takes the baseline from a reading.
func BaselineOf(r GPUReading) GPUBaseline {
	b := GPUBaseline{Level: r.Level}
	if r.Level == "manual" {
		b.Masks = map[string][]int{}
		for _, d := range GPUDomains {
			for _, l := range r.Tables[d] {
				if l.Active {
					b.Masks[d] = append(b.Masks[d], l.Index)
				}
			}
		}
	}
	return b
}

// Plan returns the writes that put the baseline back.
func (b GPUBaseline) Plan() GPUPlan {
	return GPUPlan{Level: b.Level, Masks: b.Masks}
}

// GPUApplied is what was written for a step: the level and, for "manual", each domain's
// MHz values.
type GPUApplied struct {
	Level string
	MHz   map[string][]int
}

func (a GPUApplied) MarshalJSON() ([]byte, error) {
	out := map[string]any{"level": a.Level}
	for d, v := range a.MHz {
		out[d] = v
	}
	return json.Marshal(out)
}

func (a *GPUApplied) UnmarshalJSON(b []byte) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	*a = GPUApplied{}
	for k, v := range doc {
		if k == "level" {
			if err := json.Unmarshal(v, &a.Level); err != nil {
				return err
			}
			continue
		}
		var list []int
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		if a.MHz == nil {
			a.MHz = map[string][]int{}
		}
		a.MHz[k] = list
	}
	return nil
}

// GPUStat is the least, mean and greatest clock a domain showed during a step.
type GPUStat struct {
	Min  float64 `json:"min"`
	Mean float64 `json:"mean"`
	Max  float64 `json:"max"`
}

// GPURecord is what a step records about the GPU clocks: numbers and ids only.
type GPURecord struct {
	// Requested is the setting that applied to the step (nil: none; the clocks were left
	// as they were and only sampled).
	Requested *GPUClocks         `json:"requested,omitempty"`
	Applied   *GPUApplied        `json:"applied,omitempty"`
	Summary   map[string]GPUStat `json:"summary,omitempty"`
	Samples   int                `json:"samples"`
}

// GPUSample is one line of a step's gpu_clocks.jsonl.
type GPUSample struct {
	T     float64
	TS    string
	Level string
	MHz   map[string]int
}

// Line renders the sample as one JSON line: t in seconds since the step started, with three
// decimals, as the other per-step samplers have it.
func (s GPUSample) Line() string {
	var sb strings.Builder
	lv, _ := json.Marshal(s.Level)
	ts, _ := json.Marshal(s.TS)
	fmt.Fprintf(&sb, `{"t":%.3f,"ts":%s,"level":%s`, s.T, ts, lv)
	for _, d := range GPUDomains {
		if v, ok := s.MHz[d]; ok {
			fmt.Fprintf(&sb, `,"%s":%d`, d, v)
		}
	}
	sb.WriteString("}")
	return sb.String()
}

// SummarizeGPUSamples reads a gpu_clocks.jsonl and returns the number of samples and the
// least, mean and greatest clock of each domain.
func SummarizeGPUSamples(data []byte) (int, map[string]GPUStat) {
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
		var m map[string]json.RawMessage
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		samples++
		for _, d := range GPUDomains {
			var v float64
			if raw, ok := m[d]; ok && json.Unmarshal(raw, &v) == nil {
				a := accs[d]
				if a == nil {
					a = &acc{min: v, max: v}
					accs[d] = a
				}
				a.n++
				a.sum += v
				a.min, a.max = minF(a.min, v), maxF(a.max, v)
			}
		}
	}
	out := map[string]GPUStat{}
	for d, a := range accs {
		out[d] = GPUStat{Min: a.min, Mean: float64(int(a.sum/float64(a.n)*10+0.5)) / 10, Max: a.max}
	}
	return samples, out
}

func minF(a, b float64) float64 {
	if b < a {
		return b
	}
	return a
}

func maxF(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

// GPUQueue is the GPU clocks' part of the queue state, present when gpu_clocks.enabled.
type GPUQueue struct {
	// Available: the device was found and the helper answers. Reason says why not.
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Level and Active (MHz per domain) are what the device shows: the latest sample while
	// a step is sampled, else a reading made for the status.
	Level  string         `json:"level,omitempty"`
	Active map[string]int `json:"active,omitempty"`
	// Pinned: the daemon has a clock setting applied that is not the baseline.
	Pinned bool `json:"pinned"`
	// Sampling: a step is being sampled now.
	Sampling bool `json:"sampling,omitempty"`
	// Requested is the setting of the running step.
	Requested *GPUClocks `json:"requested,omitempty"`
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
func (s JobSpec) GPUFor(i int) *GPUClocks {
	if i >= 0 && i < len(s.Steps) && s.Steps[i].GPUClocks != nil {
		return s.Steps[i].GPUClocks
	}
	return s.GPUClocks
}

// GPUCheck validates every setting of a job against the device's levels. what lists the
// problems found, each naming the job or the step and the domain.
func (s JobSpec) GPUCheck(r GPUReading) []string {
	var problems []string
	check := func(where string, g *GPUClocks) {
		if g == nil {
			return
		}
		if _, err := g.Plan(r); err != nil {
			problems = append(problems, where+": "+err.Error())
		}
	}
	check("gpu_clocks", s.GPUClocks)
	for i, st := range s.Steps {
		check(fmt.Sprintf("step %d gpu_clocks", i+1), st.GPUClocks)
	}
	return problems
}
