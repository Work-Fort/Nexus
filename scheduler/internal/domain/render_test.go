package domain_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func server(t *testing.T, doc string) domain.ServerSpec {
	t.Helper()
	job, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}],"server":`+doc+`}`), testkit.Policy(8080))
	if err != nil {
		t.Fatal(err)
	}
	return job.Server
}

const ram16 = `{"flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}}`

func changed(a, b string) [][2]string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	var out [][2]string
	for i := range x {
		if i < len(y) && x[i] != y[i] {
			out = append(out, [2]string{x[i], y[i]})
		}
	}
	return out
}

func TestRenderReplaceAndAppend(t *testing.T) {
	base, _ := testkit.Baseline(t)
	got, err := domain.RenderUnit(base, server(t, ram16))
	if err != nil {
		t.Fatal(err)
	}
	diff := changed(base, got)
	if len(diff) != 2 || diff[0][1] != `  --cache-ram-bytes 17179869184 \` || diff[1][1] != "  --temperature 1.0 --top-p 0.95 --top-k 20 --log-level debug" {
		t.Errorf("unexpected changes: %q", diff)
	}
	if same, _ := domain.RenderUnit(base, domain.ServerSpec{Baseline: true}); same != base {
		t.Error("baseline does not render to itself")
	}
	if d := domain.UnifiedDiff(base, got); strings.Count(d, "\n") != 4 || !strings.Contains(d, "+101:   --temperature 1.0 --top-p 0.95 --top-k 20 --log-level debug") {
		t.Errorf("diff:\n%s", d)
	}
}

func TestRenderRemoveBareAndWholeLine(t *testing.T) {
	base, _ := testkit.Baseline(t)
	got, err := domain.RenderUnit(base, server(t, `{"flags":{"--cache-ram-bytes":null,"--top-k":null,"--verbose":true,"--max-pending":8}}`))
	if err != nil {
		t.Fatal(err)
	}
	sum, err := domain.SummarizeUnit(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sum.ServerFlags, "--cache-ram-bytes") || strings.Contains(sum.ServerFlags, "--top-k") {
		t.Errorf("flags not removed: %s", sum.ServerFlags)
	}
	for _, want := range []string{"  --sessions 4 --context 204800 --max-pending 8 \\\n",
		"--dflash-model /models/qwen3.8-27b/Qwen3.8-27B-DFlash2-Q4_K_M.gguf \\\n  --temperature 1.0 --top-p 0.95 --verbose\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered unit lacks %q", want)
		}
	}
	if len(strings.Split(got, "\n")) != len(strings.Split(base, "\n"))-1 {
		t.Error("the emptied line was not dropped")
	}
	if sum.Sessions != 4 || sum.Context != 204800 || !strings.HasPrefix(sum.ServerFlags, "image=0.34.0 --host 0.0.0.0") {
		t.Errorf("summary: %+v", sum)
	}
}

func TestRenderImageAndVolume(t *testing.T) {
	base, _ := testkit.Baseline(t)
	spec := server(t, `{"image_tag":"0.35.0","volumes":{"~/.local/share/gufo/cache-disk":"/cache"}}`)
	got, err := domain.RenderUnit(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nImage=ghcr.io/gufo-org/toolboxes/gufo-runtime:0.35.0\n",
		"Volume=%h/.local/share/gufo/models:/models:ro\nVolume=%h/.local/share/gufo/cache-disk:/cache\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered unit lacks %q", want)
		}
	}
	if dirs := domain.VolumeDirs(spec); len(dirs) != 1 || dirs[0] != ".local/share/gufo/cache-disk" {
		t.Errorf("volume dirs: %v", dirs)
	}
	if _, err := domain.RenderUnit(base, server(t, `{"volumes":{"~/.local/share/gufo/x":"/models"}}`)); err == nil {
		t.Error("a container path the baseline already mounts was accepted")
	}
}

func TestRenderRefusesOddBaselinesAndUncheckedSpecs(t *testing.T) {
	base, _ := testkit.Baseline(t)
	spec := server(t, ram16)
	for name, odd := range map[string]string{
		"two exec":   base + "\nExec=other\n",
		"shell char": strings.Replace(base, "--top-k 20", "--top-k 20 ; id", 1),
		"not gufo":   strings.Replace(base, "Exec=gufo serve", "Exec=sh -c gufo serve", 1),
	} {
		if _, err := domain.RenderUnit(odd, spec); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	// RenderUnit checks again, whatever the caller did
	bad := domain.ServerSpec{Flags: map[string]domain.FlagEdit{"--a": {Value: "$(id)"}}}
	if _, err := domain.RenderUnit(base, bad); err == nil {
		t.Error("an unvalidated value was rendered")
	}
}

// The hand-made variant units from the night nexus replaced the scripts. They live in
// the owner's scratch area, so the test is skipped elsewhere.
func TestRenderAgainstHandMadeUnits(t *testing.T) {
	dir := os.Getenv("NEXUS_UNIT_FIXTURES")
	if dir == "" {
		dir = filepath.Join(testkit.Root(), "..", "..", "..", "..", "tmp", "research-build")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Skipf("the hand-made variant units are not here (%s): set NEXUS_UNIT_FIXTURES", dir)
		}
		return string(b)
	}
	live := read("unit-live.txt")
	for name, doc := range map[string]string{
		"unit-ram16g.txt":     ram16,
		"unit-ram16g-035.txt": `{"image_tag":"0.35.0","flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}}`,
	} {
		got, err := domain.RenderUnit(live, server(t, doc))
		if err != nil || got != read(name) {
			t.Errorf("%s: the rendering is not byte-identical (%v)", name, err)
		}
	}
	// The disk-cache variant differs in one way: the hand-made unit put the two new
	// --cache-disk flags on the --cache-ram-bytes line; the renderer adds every new flag at
	// the end of the command. Same flags and values; every other line is identical.
	want := read("unit-ram4g-disk.txt")
	got, err := domain.RenderUnit(live, server(t, `{"flags":{"--cache-disk":"/cache","--cache-disk-bytes":"34359738368","--log-level":"debug"},"volumes":{"~/.local/share/gufo/cache-disk":"/cache"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if diff := changed(want, got); len(diff) != 2 || len(strings.Split(want, "\n")) != len(strings.Split(got, "\n")) {
		t.Fatalf("expected exactly the two lines of the serve command to differ, got %q", diff)
	}
	flags := func(unit string) string {
		sum, err := domain.SummarizeUnit(unit)
		if err != nil {
			t.Fatal(err)
		}
		words := strings.Fields(sum.ServerFlags)
		at := 0
		for i, w := range words {
			if w == "llm" {
				at = i + 1
			}
		}
		var pairs []string
		for i := at; i+1 < len(words); i += 2 {
			pairs = append(pairs, words[i]+" "+words[i+1])
		}
		sort.Strings(pairs)
		return strings.Join(words[:at], " ") + " | " + strings.Join(pairs, " | ")
	}
	if flags(want) != flags(got) {
		t.Errorf("flags differ:\n%s\n%s", flags(want), flags(got))
	}
}
