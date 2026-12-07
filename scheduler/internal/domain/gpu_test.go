package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// device is a fixture: generic numbers, not any real device's table. Its clock names are
// data, as a device's adapter would describe them.
func device() domain.GPUDevice {
	return domain.GPUDevice{
		ID:       "dev0",
		Levels:   []string{"auto", "manual", "high", "low"},
		PinLevel: "manual",
		Domains: []domain.GPUDomain{
			{Name: "sclk", MHz: []int{600, 1500, 2500}, Settable: true},
			{Name: "mclk", MHz: []int{400, 800, 1000}, Settable: true},
			{Name: "fclk", MHz: []int{400, 1000, 1600}, Settable: true},
		},
	}
}

// otherDevice names its clocks differently: nothing in the domain depends on the names.
func otherDevice() domain.GPUDevice {
	return domain.GPUDevice{
		ID:       "dev1",
		Levels:   []string{"auto", "locked"},
		PinLevel: "locked",
		Domains: []domain.GPUDomain{
			{Name: "gfx", MHz: []int{210, 1410}, Settable: true},
			{Name: "mem", MHz: []int{5001}, Settable: true},
		},
	}
}

func gpuPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	p.GPUClocks = true
	return p
}

func gpuDoc(job, step string) []byte {
	return []byte(`{"owner":"o"` + job + `,"steps":[{"tool":"fake","args":["exp1"]` + step + `}]}`)
}

func parseProblems(p *domain.Policy, raw []byte) string {
	if _, err := domain.ParseJob(raw, p); err != nil {
		return err.Error()
	}
	return ""
}

func TestGPUSettingForms(t *testing.T) {
	cases := []struct {
		name, value, want string
		level             string // the effective level on device()
		bad               string
	}{
		{"auto", `"auto"`, `"auto"`, "auto", ""},
		{"level only", `{"performance_level":"auto"}`, `"auto"`, "auto", ""},
		{"manual only", `{"performance_level":"manual"}`, `{"performance_level":"manual"}`, "manual", ""},
		{"high", `{"performance_level":"high"}`, `{"performance_level":"high"}`, "high", ""},
		{"clocks imply the pin level", `{"mclk":1000,"fclk":1600}`, `{"fclk":1600,"mclk":1000}`, "manual", ""},
		{"explicit level and a list", `{"performance_level":"manual","sclk":[1500,600,1500]}`, `{"performance_level":"manual","sclk":[600,1500]}`, "manual", ""},
		{"any clock name is data", `{"gfx":1410}`, `{"gfx":1410}`, "manual", ""},
		{"empty object", `{}`, "", "", "an empty object"},
		{"other string", `"manual"`, "", "", `only string is "auto"`},
		{"number", `5`, "", "", "must be"},
		{"null", `null`, "", "", "only string is"},
		{"clock name with upper case", `{"MCLK":800}`, "", "", "is not a clock name"},
		{"clock name that is a path", `{"../x":800}`, "", "", "is not a clock name"},
		{"zero MHz", `{"mclk":0}`, "", "", "mclk: a MHz value from 1 to 10000"},
		{"too many MHz", `{"mclk":10001}`, "", "", "mclk: a MHz value"},
		{"fraction", `{"mclk":800.5}`, "", "", "mclk: a MHz value"},
		{"string MHz", `{"mclk":"800"}`, "", "", "mclk: a MHz value"},
		{"empty list", `{"mclk":[]}`, "", "", "mclk: a MHz value"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var g domain.GPUClockSetting
			err := json.Unmarshal([]byte(c.value), &g)
			if c.bad != "" {
				if err == nil || !strings.Contains(err.Error(), c.bad) {
					t.Fatalf("err = %v, want %q", err, c.bad)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, _ := json.Marshal(g)
			if string(out) != c.want {
				t.Errorf("marshalled %s, want %s", out, c.want)
			}
			if g.Level != "" && c.level == "" || len(g.Clocks) > 0 && g.Effective(device()) != "manual" {
				t.Errorf("level %s", g.Effective(device()))
			}
			var back domain.GPUClockSetting
			if err := json.Unmarshal(out, &back); err != nil {
				t.Errorf("the stored form does not read back: %v", err)
			}
		})
	}
}

func TestEffectiveLevelComesFromTheDevice(t *testing.T) {
	pin := domain.GPUClockSetting{Clocks: map[string][]int{"gfx": {1410}}}
	for _, c := range []struct {
		dev  domain.GPUDevice
		set  domain.GPUClockSetting
		want string
	}{
		{device(), pin, "manual"},
		{otherDevice(), pin, "locked"},
		{device(), domain.GPUClockSetting{}, "auto"},
		{device(), domain.GPUClockSetting{Level: "high"}, "high"},
		{otherDevice(), domain.GPUClockSetting{Level: "auto"}, "auto"},
	} {
		if got := c.set.Effective(c.dev); got != c.want {
			t.Errorf("%s %+v: %s, want %s", c.dev.ID, c.set, got, c.want)
		}
	}
}

func TestCheckAgainstTheDeviceDescription(t *testing.T) {
	cases := []struct {
		name string
		dev  domain.GPUDevice
		set  domain.GPUClockSetting
		want string // a problem that must appear; "" for none
	}{
		{"offered MHz", device(), domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {800, 1000}}}, ""},
		{"auto", device(), domain.GPUClockSetting{Level: "auto"}, ""},
		{"MHz not offered, with the levels", device(), domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {900}}}, "mclk: 900 MHz is not a level of this device (offered: 400, 800, 1000)"},
		{"unknown domain, with the domains", device(), domain.GPUClockSetting{Clocks: map[string][]int{"socclk": {900}}}, "socclk: this device has no such clock (offered: sclk, mclk, fclk)"},
		{"performance level not offered", device(), domain.GPUClockSetting{Level: "profile_peak"}, "profile_peak is not offered by this device (offered: auto, manual, high, low)"},
		{"clocks with another level", device(), domain.GPUClockSetting{Level: "high", Clocks: map[string][]int{"mclk": {800}}}, "clocks are pinned with the performance level manual, not high"},
		{"clocks with the pin level", device(), domain.GPUClockSetting{Level: "manual", Clocks: map[string][]int{"mclk": {800}}}, ""},
		{"another device's names", otherDevice(), domain.GPUClockSetting{Clocks: map[string][]int{"gfx": {1410}, "mem": {5001}}}, ""},
		{"another device's pin level", otherDevice(), domain.GPUClockSetting{Level: "manual"}, "manual is not offered by this device (offered: auto, locked)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.set.Check(c.dev)
			if c.want == "" {
				if len(got) != 0 {
					t.Errorf("problems: %v", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], c.want) {
				t.Errorf("problems %v, want %q", got, c.want)
			}
		})
	}
}

func TestVerifyComparesLevelAndPinnedClocks(t *testing.T) {
	dev := device()
	set := domain.GPUClockSetting{Level: "manual", Clocks: map[string][]int{"mclk": {800, 1000}}}
	cases := []struct {
		name string
		st   domain.GPUClockState
		want string
	}{
		{"wrong level", domain.GPUClockState{Level: "auto", Clocks: map[string]int{"mclk": 800}}, "performance level is auto, asked for manual"},
		{"a clock outside the list", domain.GPUClockState{Level: "manual", Clocks: map[string]int{"mclk": 400}}, "mclk runs at 400 MHz"},
		{"no clock shown", domain.GPUClockState{Level: "manual"}, "mclk shows no clock"},
		{"as asked", domain.GPUClockState{Level: "manual", Clocks: map[string]int{"mclk": 1000, "sclk": 2500}}, ""}, // a free domain may run anywhere
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := set.Verify(dev, c.st)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("err = %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("err = %v, want %q", err, c.want)
			case c.want != "" && !errors.Is(err, domain.ErrGPUClockMismatch):
				t.Errorf("not an ErrGPUClockMismatch: %v", err)
			}
		})
	}
	// the automatic level checks the level only
	if err := (domain.GPUClockSetting{Level: "auto"}).Verify(dev, domain.GPUClockState{Level: "auto"}); err != nil {
		t.Errorf("auto: %v", err)
	}
}

func TestVerifyRestore(t *testing.T) {
	dev := device()
	cases := []struct {
		name     string
		base, st domain.GPUClockState
		bad      bool
	}{
		{"auto baseline, auto now", domain.GPUClockState{Level: "auto"}, domain.GPUClockState{Level: "auto", Clocks: map[string]int{"mclk": 400}}, false},
		{"auto baseline, still pinned", domain.GPUClockState{Level: "auto"}, domain.GPUClockState{Level: "manual"}, true},
		{"manual baseline back", domain.GPUClockState{Level: "manual", Clocks: map[string]int{"mclk": 800}}, domain.GPUClockState{Level: "manual", Clocks: map[string]int{"mclk": 800, "sclk": 600}}, false},
		{"manual baseline, another clock", domain.GPUClockState{Level: "manual", Clocks: map[string]int{"mclk": 800}}, domain.GPUClockState{Level: "manual", Clocks: map[string]int{"mclk": 1000}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := domain.VerifyRestore(dev, c.base, c.st); (err != nil) != c.bad {
				t.Errorf("err = %v, want failure %v", err, c.bad)
			}
		})
	}
}

func TestJobAndStepFields(t *testing.T) {
	p := gpuPolicy()
	spec, err := domain.ParseJob(gpuDoc(`,"gpu_clocks":{"mclk":1000},"gpu_settle_s":5`, `,"gpu_clocks":"auto"`), p)
	if err != nil {
		t.Fatal(err)
	}
	if spec.GPUSettleS == nil || *spec.GPUSettleS != 5 {
		t.Errorf("settle %v", spec.GPUSettleS)
	}
	if g := spec.GPUFor(0); g == nil || g.Pins() || g.Effective(device()) != "auto" {
		t.Errorf("the step's own setting replaces the job's entirely: %+v", g)
	}
	if !spec.GPUWants() {
		t.Error("GPUWants")
	}
	// the job's setting applies to a step without one
	spec, err = domain.ParseJob([]byte(`{"owner":"o","gpu_clocks":{"mclk":800},"steps":[{"tool":"fake","args":["exp1"]}]}`), p)
	if err != nil {
		t.Fatal(err)
	}
	if g := spec.GPUFor(0); g == nil || g.Short() != "mclk 800" {
		t.Errorf("job setting: %+v", g)
	}
	// the stored job reads back
	b, _ := json.Marshal(spec)
	var back domain.JobSpec
	if err := json.Unmarshal(b, &back); err != nil || back.GPUClocks == nil || back.GPUClocks.Short() != "mclk 800" {
		t.Errorf("round trip: %v %+v", err, back.GPUClocks)
	}
	// no gpu_clocks anywhere
	spec, _ = domain.ParseJob(gpuDoc("", ""), p)
	if spec.GPUWants() || spec.GPUFor(0) != nil {
		t.Error("a job without gpu_clocks wants none")
	}
}

func TestJobRefusals(t *testing.T) {
	on, off := gpuPolicy(), testkit.Policy(8080)
	bg := []byte(`{"owner":"o","lane":"background","gpu_clocks":"auto","steps":[{"tool":"fetch","args":["exp1"]}]}`)
	bgStep := []byte(`{"owner":"o","lane":"background","steps":[{"tool":"fetch","args":["exp1"],"gpu_clocks":"auto"}]}`)
	cases := []struct {
		name string
		p    *domain.Policy
		doc  []byte
		want string
	}{
		{"disabled", off, gpuDoc(`,"gpu_clocks":"auto"`, ""), "gpu_clocks.driver is none"},
		{"disabled, step", off, gpuDoc("", `,"gpu_clocks":{"mclk":800}`), "gpu_clocks.driver is none"},
		{"background", on, bg, "background job may not set GPU clocks"},
		{"background step", on, bgStep, "background job may not set GPU clocks"},
		{"empty object", on, gpuDoc(`,"gpu_clocks":{}`, ""), "an empty object"},
		{"step empty, names the step", on, gpuDoc("", `,"gpu_clocks":{}`), "step 1 gpu_clocks"},
		{"settle too long", on, gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":61`, ""), "gpu_settle_s"},
		{"settle negative", on, gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":-1`, ""), "gpu_settle_s"},
		{"settle fraction", on, gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":1.5`, ""), "gpu_settle_s"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseProblems(c.p, c.doc); !strings.Contains(got, c.want) {
				t.Errorf("problems %q, want %q", got, c.want)
			}
		})
	}
	for _, ok := range []string{"0", "60"} {
		if got := parseProblems(on, gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":`+ok, "")); got != "" {
			t.Errorf("settle %s: %s", ok, got)
		}
	}
}

func TestJobCheckAgainstTheDevice(t *testing.T) {
	spec, err := domain.ParseJob(gpuDoc(`,"gpu_clocks":{"mclk":1000}`, `,"gpu_clocks":{"sclk":[1500,1501]}`), gpuPolicy())
	if err != nil {
		t.Fatal(err)
	}
	got := spec.GPUCheck(device())
	if len(got) != 1 || !strings.Contains(got[0], "step 1 gpu_clocks.sclk: 1501 MHz is not a level of this device (offered: 600, 1500, 2500)") {
		t.Errorf("%v", got)
	}
	spec, _ = domain.ParseJob(gpuDoc(`,"gpu_clocks":{"mclk":900}`, ""), gpuPolicy())
	if got := spec.GPUCheck(device()); len(got) != 1 || !strings.HasPrefix(got[0], "gpu_clocks.mclk: 900 MHz") {
		t.Errorf("job-level: %v", got)
	}
	// a clock name the device does not have is refused, listing the ones it has
	spec, _ = domain.ParseJob(gpuDoc(`,"gpu_clocks":{"gfx":1410}`, ""), gpuPolicy())
	if got := spec.GPUCheck(device()); len(got) != 1 || !strings.Contains(got[0], "gfx: this device has no such clock (offered: sclk, mclk, fclk)") {
		t.Errorf("unknown domain: %v", got)
	}
	if got := spec.GPUCheck(otherDevice()); len(got) != 0 {
		t.Errorf("the same job on a device that has it: %v", got)
	}
}

func TestSamplesAndSummary(t *testing.T) {
	var lines []string
	for i, m := range []int{800, 1000, 1000} {
		lines = append(lines, domain.GPUSample{T: float64(i) + 0.0004, TS: "2026-01-01T00:00:0" + string(rune('0'+i)) + ".5Z", Level: "manual", Clocks: map[string]int{"mclk": m, "sclk": 1500}}.Line())
	}
	if want := `{"t":0.000,"ts":"2026-01-01T00:00:00.5Z","level":"manual","clocks":{"mclk":800,"sclk":1500}}`; lines[0] != want {
		t.Errorf("line: %s\nwant %s", lines[0], want)
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("not JSON: %s", l)
		}
	}
	n, sum := domain.SummarizeGPUSamples([]byte(strings.Join(lines, "\n") + "\nnot json\n"))
	if n != 3 || sum == nil || sum.Clocks["mclk"].Min != 800 || sum.Clocks["mclk"].Max != 1000 || sum.Clocks["mclk"].Mean != 933.3 || sum.Clocks["sclk"].Mean != 1500 {
		t.Errorf("%d %+v", n, sum)
	}
	if _, has := sum.Clocks["fclk"]; has {
		t.Error("a domain that was never sampled has a summary")
	}
	if n, sum := domain.SummarizeGPUSamples(nil); n != 0 || sum != nil {
		t.Errorf("no samples: %d %+v", n, sum)
	}
}

func TestRecordShape(t *testing.T) {
	g := &domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {1000}}}
	rec := domain.GPURecord{Requested: g, Applied: &domain.GPUApplied{Level: "manual", Clocks: map[string][]int{"mclk": {1000}}},
		Summary: &domain.GPUSummary{Clocks: map[string]domain.GPUStat{"mclk": {Min: 1000, Mean: 1000, Max: 1000}}}, Samples: 3}
	b, _ := json.Marshal(rec)
	want := `{"requested":{"mclk":1000},"applied":{"level":"manual","clocks":{"mclk":[1000]}},"summary":{"clocks":{"mclk":{"min":1000,"mean":1000,"max":1000}}},"samples":3}`
	if string(b) != want {
		t.Errorf("%s\nwant %s", b, want)
	}
	var back domain.GPURecord
	if err := json.Unmarshal(b, &back); err != nil || back.Applied == nil || back.Applied.Level != "manual" || back.Summary.Clocks["mclk"].Max != 1000 {
		t.Errorf("round trip: %v %+v", err, back)
	}
}

func TestShortIsSortedAndTheSettingIsNeverAFileName(t *testing.T) {
	g := domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {1000}, "fclk": {1000, 1600}}}
	if got := g.Short(); got != "fclk 1000/1600 mclk 1000" {
		t.Errorf("short %q", got)
	}
	if got := (domain.GPUClockSetting{}).Short(); got != "auto" {
		t.Errorf("empty short %q", got)
	}
}

func TestUnavailableIsAnErrGPUUnavailable(t *testing.T) {
	var err error = &domain.GPUUnavailable{Reason: "no_device"}
	if !errors.Is(err, domain.ErrGPUUnavailable) {
		t.Error("not an ErrGPUUnavailable")
	}
}
