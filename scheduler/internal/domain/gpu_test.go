package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"nexus/internal/domain"
	"nexus/internal/testkit"
)

// fixture levels: generic numbers, not any real device's table
func fixture() domain.GPUReading {
	r := domain.GPUReading{Level: "auto", Tables: map[string][]domain.GPULevel{}}
	for d, mhz := range map[string][]int{"sclk": {600, 1500, 2500}, "mclk": {400, 800, 1000}, "fclk": {400, 1000, 1600}, "socclk": {600, 900, 1200}} {
		for i, v := range mhz {
			r.Tables[d] = append(r.Tables[d], domain.GPULevel{Index: i, MHz: v, Active: i == 0})
		}
	}
	return r
}

func gpuPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	p.GPUClocks = true
	return p
}

func gpuDoc(job, step string) []byte {
	return []byte(`{"owner":"o"` + job + `,"steps":[{"tool":"fake","args":["exp1"]` + step + `}]}`)
}

func gpuProblems(t *testing.T, p *domain.Policy, raw []byte) string {
	t.Helper()
	_, err := domain.ParseJob(raw, p)
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestGPUClocksForms(t *testing.T) {
	cases := []struct {
		name, value, want, level string
		bad                      string
	}{
		{"auto", `"auto"`, `"auto"`, "auto", ""},
		{"level only", `{"performance_level":"auto"}`, `"auto"`, "auto", ""},
		{"manual only", `{"performance_level":"manual"}`, `{"performance_level":"manual"}`, "manual", ""},
		{"high", `{"performance_level":"high"}`, `{"performance_level":"high"}`, "high", ""},
		{"profile_peak", `{"performance_level":"profile_peak"}`, `{"performance_level":"profile_peak"}`, "profile_peak", ""},
		{"clocks imply manual", `{"mclk":1000,"fclk":1600}`, `{"fclk":1600,"mclk":1000,"performance_level":"manual"}`, "manual", ""},
		{"explicit manual", `{"performance_level":"manual","sclk":[1500,600,1500]}`, `{"performance_level":"manual","sclk":[600,1500]}`, "manual", ""},
		{"empty object", `{}`, "", "", "an empty object"},
		{"clocks with auto", `{"performance_level":"auto","mclk":1000}`, "", "", "not auto"},
		{"clocks with high", `{"performance_level":"high","mclk":1000}`, "", "", "not high"},
		{"unknown level", `{"performance_level":"turbo"}`, "", "", "performance_level: one of"},
		{"unknown key", `{"pclk":1000}`, "", "", "unknown key pclk"},
		{"power limit key", `{"ppt":100}`, "", "", "unknown key ppt"},
		{"other string", `"manual"`, "", "", `only string is "auto"`},
		{"number", `5`, "", "", "must be"},
		{"null", `null`, "", "", "only string is"},
		{"zero MHz", `{"mclk":0}`, "", "", "mclk: a MHz value from 1 to 10000"},
		{"too many MHz", `{"mclk":10001}`, "", "", "mclk: a MHz value"},
		{"fraction", `{"mclk":800.5}`, "", "", "mclk: a MHz value"},
		{"string MHz", `{"mclk":"800"}`, "", "", "mclk: a MHz value"},
		{"empty list", `{"mclk":[]}`, "", "", "mclk: a MHz value"},
	}
	for _, c := range cases {
		var g domain.GPUClocks
		err := json.Unmarshal([]byte(c.value), &g)
		if c.bad != "" {
			if err == nil || !strings.Contains(err.Error(), c.bad) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.bad)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		out, _ := json.Marshal(g)
		if string(out) != c.want {
			t.Errorf("%s: marshalled %s, want %s", c.name, out, c.want)
		}
		if g.EffectiveLevel() != c.level {
			t.Errorf("%s: level %s, want %s", c.name, g.EffectiveLevel(), c.level)
		}
		var back domain.GPUClocks
		if err := json.Unmarshal(out, &back); err != nil {
			t.Errorf("%s: the stored form does not read back: %v", c.name, err)
		}
	}
}

func TestPlanMapsMHzToIndicesAndFillsTheOtherDomains(t *testing.T) {
	var g domain.GPUClocks
	if err := json.Unmarshal([]byte(`{"mclk":[800,1000],"fclk":1600}`), &g); err != nil {
		t.Fatal(err)
	}
	p, err := g.Plan(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if p.Level != "manual" {
		t.Errorf("level %s", p.Level)
	}
	want := map[string]string{"mclk": "1 2", "fclk": "2", "sclk": "0 1 2", "socclk": "0 1 2"} // unmentioned: the full mask
	for d, w := range want {
		if got := domain.MaskText(p.Masks[d]); got != w {
			t.Errorf("%s mask %q, want %q", d, got, w)
		}
	}
	if got := p.MHz["mclk"]; len(got) != 2 || got[0] != 800 || got[1] != 1000 {
		t.Errorf("mclk MHz %v", got)
	}
	// "auto" and the other levels write the level only
	for _, level := range []string{"auto", "high", "low", "profile_peak"} {
		p, err := domain.GPUClocks{Level: level}.Plan(fixture())
		if err != nil || p.Level != level || len(p.Masks) != 0 {
			t.Errorf("%s: %+v %v", level, p, err)
		}
	}
}

func TestPlanRefusesAnMHzTheDeviceDoesNotList(t *testing.T) {
	g := domain.GPUClocks{Clocks: map[string][]int{"mclk": {900}}}
	_, err := g.Plan(fixture())
	if err == nil || !strings.Contains(err.Error(), "mclk: 900 MHz is not a level of this device (offered: 400, 800, 1000)") {
		t.Errorf("err = %v", err)
	}
	gone := fixture()
	delete(gone.Tables, "fclk")
	if _, err := (domain.GPUClocks{Clocks: map[string][]int{"fclk": {1000}}}).Plan(gone); err == nil || !strings.Contains(err.Error(), "fclk") {
		t.Errorf("a domain without a table: %v", err)
	}
	// a domain nobody pinned and the device lacks is simply left out
	if p, err := (domain.GPUClocks{Clocks: map[string][]int{"mclk": {800}}}).Plan(gone); err != nil || len(p.Masks["fclk"]) != 0 {
		t.Errorf("unpinned missing domain: %+v %v", p, err)
	}
}

func TestVerifyComparesLevelAndActiveClock(t *testing.T) {
	g := domain.GPUClocks{Clocks: map[string][]int{"mclk": {1000}}}
	p, _ := g.Plan(fixture())
	r := fixture()
	if err := p.Verify(r); err == nil || !strings.Contains(err.Error(), "performance level is auto, asked for manual") {
		t.Errorf("level: %v", err)
	}
	r.Level = "manual"
	if err := p.Verify(r); err == nil || !strings.Contains(err.Error(), "mclk runs at 400 MHz") {
		t.Errorf("clock: %v", err)
	}
	for i := range r.Tables["mclk"] {
		r.Tables["mclk"][i].Active = r.Tables["mclk"][i].MHz == 1000
	}
	if err := p.Verify(r); err != nil {
		t.Errorf("shown as asked: %v", err)
	}
	noStar := fixture()
	noStar.Level = "manual"
	for i := range noStar.Tables["mclk"] {
		noStar.Tables["mclk"][i].Active = false
	}
	if err := p.Verify(noStar); err == nil {
		t.Error("a domain with no active level passed")
	}
}

func TestBaselineOfManualKeepsTheActiveLevels(t *testing.T) {
	r := fixture()
	if b := domain.BaselineOf(r); b.Level != "auto" || len(b.Masks) != 0 {
		t.Errorf("auto baseline: %+v", b)
	}
	r.Level = "manual"
	b := domain.BaselineOf(r)
	if b.Level != "manual" || domain.MaskText(b.Masks["mclk"]) != "0" {
		t.Errorf("manual baseline: %+v", b)
	}
}

func TestParseGPUTable(t *testing.T) {
	got, err := domain.ParseGPUTable("0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n")
	if err != nil || len(got) != 3 || !got[1].Active || got[2].MHz != 1000 {
		t.Errorf("%+v %v", got, err)
	}
	if got, err := domain.ParseGPUTable(""); err != nil || len(got) != 0 {
		t.Errorf("empty: %+v %v", got, err)
	}
	if _, err := domain.ParseGPUTable("garbage\n"); err == nil {
		t.Error("garbage parsed")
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
	if g := spec.GPUFor(0); g == nil || g.EffectiveLevel() != "auto" || g.Pins() {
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

func TestGPUClocksRefusals(t *testing.T) {
	on, off := gpuPolicy(), testkit.Policy(8080)
	if got := gpuProblems(t, off, gpuDoc(`,"gpu_clocks":"auto"`, "")); !strings.Contains(got, "gpu_clocks.enabled is false") {
		t.Errorf("disabled: %q", got)
	}
	if got := gpuProblems(t, off, gpuDoc("", `,"gpu_clocks":{"mclk":800}`)); !strings.Contains(got, "gpu_clocks.enabled is false") {
		t.Errorf("disabled, step: %q", got)
	}
	bg := []byte(`{"owner":"o","lane":"background","gpu_clocks":"auto","steps":[{"tool":"fetch","args":["exp1"]}]}`)
	if got := gpuProblems(t, on, bg); !strings.Contains(got, "background job may not set GPU clocks") {
		t.Errorf("background: %q", got)
	}
	bgStep := []byte(`{"owner":"o","lane":"background","steps":[{"tool":"fetch","args":["exp1"],"gpu_clocks":"auto"}]}`)
	if got := gpuProblems(t, on, bgStep); !strings.Contains(got, "background job may not set GPU clocks") {
		t.Errorf("background step: %q", got)
	}
	for name, doc := range map[string][]byte{
		"empty object":      gpuDoc(`,"gpu_clocks":{}`, ""),
		"clocks with level": gpuDoc(`,"gpu_clocks":{"performance_level":"low","sclk":600}`, ""),
		"step empty":        gpuDoc("", `,"gpu_clocks":{}`),
		"settle too long":   gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":61`, ""),
		"settle negative":   gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":-1`, ""),
		"settle fraction":   gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":1.5`, ""),
	} {
		if got := gpuProblems(t, on, doc); got == "" {
			t.Errorf("%s was accepted", name)
		}
	}
	if got := gpuProblems(t, on, gpuDoc("", `,"gpu_clocks":{}`)); !strings.Contains(got, "step 1 gpu_clocks") {
		t.Errorf("a step's problem names the step: %q", got)
	}
	for _, ok := range []string{"0", "60"} {
		if got := gpuProblems(t, on, gpuDoc(`,"gpu_clocks":"auto","gpu_settle_s":`+ok, "")); got != "" {
			t.Errorf("settle %s: %s", ok, got)
		}
	}
}

func TestGPUCheckAgainstTheDevice(t *testing.T) {
	spec, err := domain.ParseJob(gpuDoc(`,"gpu_clocks":{"mclk":1000}`, `,"gpu_clocks":{"sclk":[1500,1501]}`), gpuPolicy())
	if err != nil {
		t.Fatal(err)
	}
	got := spec.GPUCheck(fixture())
	if len(got) != 1 || !strings.Contains(got[0], "step 1 gpu_clocks: sclk: 1501 MHz is not a level of this device (offered: 600, 1500, 2500)") {
		t.Errorf("%v", got)
	}
	spec, _ = domain.ParseJob(gpuDoc(`,"gpu_clocks":{"mclk":900}`, ""), gpuPolicy())
	if got := spec.GPUCheck(fixture()); len(got) != 1 || !strings.HasPrefix(got[0], "gpu_clocks: mclk: 900 MHz") {
		t.Errorf("job-level: %v", got)
	}
}

func TestGPUSamplesAndSummary(t *testing.T) {
	var lines []string
	for i, m := range []int{800, 1000, 1000} {
		lines = append(lines, domain.GPUSample{T: float64(i) + 0.0004, TS: "2026-01-01T00:00:0" + string(rune('0'+i)) + ".5Z", Level: "manual", MHz: map[string]int{"mclk": m, "sclk": 1500}}.Line())
	}
	if !strings.HasPrefix(lines[0], `{"t":0.000,"ts":"2026-01-01T00:00:00.5Z","level":"manual","sclk":1500,"mclk":800}`) {
		t.Errorf("line: %s", lines[0])
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("not JSON: %s", l)
		}
	}
	n, sum := domain.SummarizeGPUSamples([]byte(strings.Join(lines, "\n") + "\n"))
	if n != 3 || sum["mclk"].Min != 800 || sum["mclk"].Max != 1000 || sum["mclk"].Mean != 933.3 || sum["sclk"].Mean != 1500 {
		t.Errorf("%d %+v", n, sum)
	}
	if _, has := sum["fclk"]; has {
		t.Error("a domain that was never sampled has a summary")
	}
}

func TestGPURecordShape(t *testing.T) {
	g := &domain.GPUClocks{Clocks: map[string][]int{"mclk": {1000}}}
	rec := domain.GPURecord{Requested: g, Applied: &domain.GPUApplied{Level: "manual", MHz: map[string][]int{"mclk": {1000}, "sclk": {600, 1500}}},
		Summary: map[string]domain.GPUStat{"mclk": {Min: 1000, Mean: 1000, Max: 1000}}, Samples: 3}
	b, _ := json.Marshal(rec)
	want := `{"requested":{"mclk":1000,"performance_level":"manual"},"applied":{"level":"manual","mclk":[1000],"sclk":[600,1500]},"summary":{"mclk":{"min":1000,"mean":1000,"max":1000}},"samples":3}`
	if string(b) != want {
		t.Errorf("%s\nwant %s", b, want)
	}
	var back domain.GPURecord
	if err := json.Unmarshal(b, &back); err != nil || back.Applied == nil || back.Applied.Level != "manual" || len(back.Applied.MHz["sclk"]) != 2 {
		t.Errorf("round trip: %v %+v", err, back)
	}
}

func TestGPUTagIsNumbersAndIDsOnly(t *testing.T) {
	g := domain.GPUClocks{Clocks: map[string][]int{"mclk": {1000}, "fclk": {1000, 1600}}}
	if got := g.Short(); got != "mclk 1000 fclk 1000/1600" {
		t.Errorf("short %q", got)
	}
}
