package domain_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// files builds a listing of files of 10 bytes each, all modified at the same time.
func files(at time.Time, rels ...string) []domain.TierFile {
	var out []domain.TierFile
	for _, r := range rels {
		out = append(out, domain.TierFile{Rel: r, Size: 10, Mtime: at})
	}
	return out
}

func unitMap(us []domain.TierUnit) map[string][]string {
	m := map[string][]string{}
	for _, u := range us {
		m[u.Rel] = u.Files
	}
	return m
}

func TestTierUnitsRule(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := domain.TierUnits(files(at,
		"solo.gguf",                  // a file under the root is a unit
		"flat/a.gguf", "flat/b.json", // a directory of files only is one unit
		"fam/q4/m.gguf", "fam/q4/tok.json", // a variant directory is a unit
		"fam/q8/m.gguf",
		"fam/readme.md",                                          // a loose file beside variants is a unit
		"split-00001-of-00002.gguf", "split-00002-of-00002.gguf", // a split set at the root
		"fam/big-00001-of-00003.gguf", "fam/big-00002-of-00003.gguf", "fam/big-00003-of-00003.gguf", // loose in a model with variants
		"fam/q4/in-00001-of-00002.gguf", "fam/q4/in-00002-of-00002.gguf", // inside a variant: with it
		".cache/x", "fam/.cache/y", "fam/q4/.hidden", // hidden: never
		"half.gguf"+domain.TierSuffixTmp, "fam/q4/m.gguf"+domain.TierSuffixDel, // leftovers: never
	))
	want := map[string][]string{
		"solo.gguf":                   {"solo.gguf"},
		"flat":                        {"flat/a.gguf", "flat/b.json"},
		"fam/q4":                      {"fam/q4/in-00001-of-00002.gguf", "fam/q4/in-00002-of-00002.gguf", "fam/q4/m.gguf", "fam/q4/tok.json"},
		"fam/q8":                      {"fam/q8/m.gguf"},
		"fam/readme.md":               {"fam/readme.md"},
		"split-00001-of-00002.gguf":   {"split-00001-of-00002.gguf", "split-00002-of-00002.gguf"},
		"fam/big-00001-of-00003.gguf": {"fam/big-00001-of-00003.gguf", "fam/big-00002-of-00003.gguf", "fam/big-00003-of-00003.gguf"},
	}
	if !reflect.DeepEqual(unitMap(got), want) {
		t.Errorf("units:\n got %v\nwant %v", unitMap(got), want)
	}
	for _, u := range got {
		if u.Bytes != int64(10*len(u.Files)) || !u.Newest.Equal(at) {
			t.Errorf("%s: bytes %d newest %v", u.Rel, u.Bytes, u.Newest)
		}
	}
}

// A root that holds only part of a model folder (cold storage with a loose file retired beside a
// variant that stayed on the fast disk) makes the units the whole folder makes, once the folder
// is known to have a sub-directory: by the unit's name, or by the fast root's units.
func TestTierUnitsOfAPartialRoot(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cold := files(at, "fam/draft.gguf", "fam/mmproj.gguf", "flat/a.gguf", "flat/b.json",
		"fam/big-00001-of-00002.gguf", "fam/big-00002-of-00002.gguf")
	// alone, fam holds only files and is one unit
	if m := unitMap(domain.TierUnits(cold)); len(m["fam"]) != 4 {
		t.Errorf("alone: %v", m)
	}
	for rel, want := range map[string][]string{
		"fam/draft.gguf":              {"fam/draft.gguf"},
		"fam/big-00001-of-00002.gguf": {"fam/big-00001-of-00002.gguf", "fam/big-00002-of-00002.gguf"},
		"flat":                        {"flat/a.gguf", "flat/b.json"},
	} {
		u, ok := domain.TierUnitNamed(cold, rel)
		if !ok || !reflect.DeepEqual(u.Files, want) || u.Bytes != int64(10*len(want)) {
			t.Errorf("%s: %v %+v", rel, ok, u)
		}
	}
	// the name decides where the files alone cannot: "fam" is the folder's unit when it has no
	// variant, as here; a name whose files are not all there, or not there, is no unit
	if u, ok := domain.TierUnitNamed(cold, "fam"); !ok || len(u.Files) != 4 {
		t.Errorf("fam: %v %+v", ok, u)
	}
	for _, rel := range []string{"fam/q4", "flat/c.gguf", "other", "fam/big-00002-of-00002.gguf"} {
		if u, ok := domain.TierUnitNamed(cold, rel); ok {
			t.Errorf("%s found: %+v", rel, u)
		}
	}
	fast := domain.TierUnits(files(at, "fam/q4/m.gguf", "solo.gguf"))
	deep := domain.TierDeep(fast)
	if !reflect.DeepEqual(deep, map[string]bool{"fam": true}) {
		t.Errorf("deep: %v", deep)
	}
	got := domain.TierRegroup(domain.TierUnits(cold), deep)
	want := map[string][]string{
		"fam/draft.gguf":              {"fam/draft.gguf"},
		"fam/mmproj.gguf":             {"fam/mmproj.gguf"},
		"fam/big-00001-of-00002.gguf": {"fam/big-00001-of-00002.gguf", "fam/big-00002-of-00002.gguf"},
		"flat":                        {"flat/a.gguf", "flat/b.json"},
	}
	if !reflect.DeepEqual(unitMap(got), want) {
		t.Errorf("regrouped:\n got %v\nwant %v", unitMap(got), want)
	}
	for _, u := range got {
		if u.Bytes != int64(10*len(u.Files)) || u.Sizes[u.Files[0]] != 10 || !u.Newest.Equal(at) {
			t.Errorf("%s: bytes %d newest %v", u.Rel, u.Bytes, u.Newest)
		}
	}
}

func TestTierUnitsNewestAndModel(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fs := files(at, "fam/q4/a", "fam/q4/b", "fam/q8/c")
	fs[1].Mtime = at.Add(time.Hour)
	us := domain.TierUnits(fs)
	if len(us) != 2 || us[0].Rel != "fam/q4" || !us[0].Newest.Equal(at.Add(time.Hour)) || us[0].Model() != "fam" || !us[0].Dir {
		t.Errorf("%+v", us)
	}
	if u := domain.TierUnits(files(at, "x.gguf")); u[0].Model() != "x.gguf" || u[0].Dir {
		t.Errorf("%+v", u)
	}
}

func TestTierNeeded(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	us := domain.TierUnits(files(at,
		"fam/q4/in-00001-of-00002.gguf", "fam/q4/in-00002-of-00002.gguf", "fam/q8/m.gguf", "solo.gguf",
		"loose-00001-of-00002.gguf", "loose-00002-of-00002.gguf"))
	rels := func(us []domain.TierUnit) []string {
		var out []string
		for _, u := range us {
			out = append(out, u.Rel)
		}
		return out
	}
	// one shard of a set inside a variant: the variant unit
	got, missing := domain.TierNeeded(us, []string{"fam/q4/in-00002-of-00002.gguf", "solo.gguf", "nowhere/x"})
	if !reflect.DeepEqual(rels(got), []string{"fam/q4", "solo.gguf"}) || !reflect.DeepEqual(missing, []string{"nowhere/x"}) {
		t.Errorf("got %v missing %v", rels(got), missing)
	}
	// one shard of a loose split set: the whole set
	got, _ = domain.TierNeeded(us, []string{"loose-00002-of-00002.gguf"})
	if len(got) != 1 || len(got[0].Files) != 2 {
		t.Errorf("set: %+v", got)
	}
	// a directory: every unit under it
	got, _ = domain.TierNeeded(us, []string{"fam"})
	if !reflect.DeepEqual(rels(got), []string{"fam/q4", "fam/q8"}) {
		t.Errorf("dir: %v", rels(got))
	}
	// a name that is only the start of another name is not it
	if _, missing := domain.TierNeeded(us, []string{"fam/q"}); len(missing) != 1 {
		t.Error("prefix of a name matched")
	}
}

func TestTierLeftover(t *testing.T) {
	for rel, want := range map[string][2]string{
		"m" + domain.TierSuffixTmp:       {"m", domain.TierSuffixTmp},
		"a/b" + domain.TierSuffixDel:     {"a/b", domain.TierSuffixDel},
		"m":                              {},
		domain.TierSuffixTmp:             {}, // no unit name before the suffix
		"m" + domain.TierSuffixTmp + "x": {},
	} {
		u, k, ok := domain.TierLeftover(rel)
		if ok != (want[0] != "") || u != want[0] || k != want[1] {
			t.Errorf("TierLeftover(%q) = %q %q %v", rel, u, k, ok)
		}
	}
}

func engineFixture() *domain.EngineSettings {
	return &domain.EngineSettings{
		ModelsRootHost: "/models", ContainerModels: "/models",
		ModelFlags:     []string{"--model", "--draft-model"},
		AllowedFlags:   []string{"--model", "--draft-model", "--ctx"},
		EnvPathVars:    []string{"MODEL_FILE"},
		ConfigPathKeys: []string{"models.*.path"},
		ConfigBase:     map[string]any{"models": map[string]any{"base": map[string]any{"path": "basefam/base.bin"}}},
	}
}

func TestEngineModelPaths(t *testing.T) {
	e := engineFixture()
	spec := domain.ServerSpec{
		Flags: map[string]domain.FlagEdit{
			"--model":       {Value: "fam1/q4/model.gguf"},
			"--draft-model": {Value: "fam2/draft.gguf"},
			"--ctx":         {Value: "4096"}, // not a model flag
		},
		Env:    map[string]string{"MODEL_FILE": "fam3/w.bin", "OTHER": "x"},
		Config: map[string]any{"models": map[string]any{"mine": map[string]any{"path": "fam4/m.bin", "n": int64(3)}}},
	}
	got := domain.EngineModelPaths(e, spec)
	want := []string{"basefam/base.bin", "fam1/q4/model.gguf", "fam2/draft.gguf", "fam3/w.bin", "fam4/m.bin"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("paths: %v, want %v", got, want)
	}
	// a job's config replaces the base's value at the same path
	spec.Config = map[string]any{"models": map[string]any{"base": map[string]any{"path": "other/x.bin"}}}
	got = domain.EngineModelPaths(e, spec)
	if !reflect.DeepEqual(got, []string{"fam1/q4/model.gguf", "fam2/draft.gguf", "fam3/w.bin", "other/x.bin"}) {
		t.Errorf("merged: %v", got)
	}
	// bare and removed flags need nothing; paths that leave the root are not needs
	spec.Flags = map[string]domain.FlagEdit{"--model": {Bare: true}, "--draft-model": {Remove: true}}
	spec.Env, spec.Config = map[string]string{"MODEL_FILE": "../x"}, nil
	if got := domain.EngineModelPaths(e, spec); !reflect.DeepEqual(got, []string{"basefam/base.bin"}) {
		t.Errorf("bare: %v", got)
	}
	if domain.EngineModelPaths(nil, spec) != nil {
		t.Error("nil settings")
	}
}

func TestEngineModelPathsJobDir(t *testing.T) {
	e := engineFixture()
	e.ModelsMount = domain.MountJobDir
	e.ExtraMounts = []domain.ExtraMount{{From: "extra", To: "/extra"}}
	spec := domain.ServerSpec{ModelsDir: "famx/variant", Env: map[string]string{"MODEL_FILE": "w.bin"}}
	got := domain.EngineModelPaths(e, spec)
	// the whole models dir is mounted, so it is needed whatever the paths under it say
	if len(got) == 0 || got[0] != "famx/variant" {
		t.Errorf("job dir: %v", got)
	}
	for _, g := range got {
		if g != "famx/variant" && !strings.HasPrefix(g, "famx/variant/") {
			t.Errorf("%q is outside the models dir", g)
		}
	}
}

func TestTierCandidates(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return time.Date(2026, 1, 1, h, 0, 0, 0, time.UTC) }
	units := []domain.TierUnit{
		{Rel: "old", Newest: at(1)},
		{Rel: "mid", Newest: at(5)},
		{Rel: "new", Newest: at(9)},
		{Rel: "pinned", Newest: at(0)},
		{Rel: "tie-b", Newest: at(7)},
		{Rel: "tie-a", Newest: at(7)},
		{Rel: "writing", Newest: now.Add(-5 * time.Minute)}, // a file changed 5 minutes ago
		{Rel: "settled", Newest: now.Add(-16 * time.Minute)},
	}
	// "new" was used long after its files changed: the stamp wins; "writing" is never a
	// candidate whatever its stamp says; "settled" (no stamp) is as old as its newest file
	use := map[string]time.Time{"new": at(11), "old": at(8), "writing": at(0)}
	got, recent := domain.TierCandidates(units, map[string]bool{"pinned": true}, use, now, 15*time.Minute)
	var names []string
	for _, u := range got {
		names = append(names, u.Rel)
	}
	want := []string{"mid", "tie-a", "tie-b", "old", "new", "settled"}
	if !reflect.DeepEqual(names, want) || recent != 1 {
		t.Errorf("order: %v (recent %d), want %v", names, recent, want)
	}
	// a fresh download with no stamp is as new as its newest file, so it goes last
	got, _ = domain.TierCandidates([]domain.TierUnit{{Rel: "download", Newest: now.Add(-time.Hour)}, {Rel: "shelf", Newest: now.Add(-30 * 24 * time.Hour)}}, nil, nil, now, 15*time.Minute)
	if len(got) != 2 || got[0].Rel != "shelf" {
		t.Errorf("fresh download: %v", got)
	}
}

func TestTierMountCommandRules(t *testing.T) {
	d := domain.DiskSettings{
		Volumes: []domain.DiskVolume{{Name: "f", Path: "/", MinFreeGiB: 5}, {Name: "c", Path: "/mnt/c"}},
		Roots:   []domain.DiskRoot{{Name: "a", Path: "/a", Volume: "f"}, {Name: "b", Path: "/mnt/c/b", Volume: "c"}},
	}
	for name, argv := range map[string][]string{"sudo": {"sudo", "mount", "/mnt/c"}, "path to sudo": {"/usr/bin/sudo", "x"}, "empty word": {"mount", ""}} {
		d.Tiering = domain.DiskTiering{Enabled: true, FastRoot: "a", ColdRoot: "b", MountCommand: argv}
		if d.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	d.Tiering = domain.DiskTiering{Enabled: true, FastRoot: "a", ColdRoot: "b", MountCommand: []string{"mount", "/mnt/c"}, SettleMin: 30}
	if err := d.Validate(); err != nil {
		t.Errorf("valid command: %v", err)
	}
	p, _ := d.Tier()
	if p.Settle != 30*time.Minute || len(p.MountCommand) != 2 {
		t.Errorf("plan %+v", p)
	}
	d.Tiering.SettleMin = -1
	if d.Validate() == nil {
		t.Error("negative settle accepted")
	}
}

func TestDiskSettingsTier(t *testing.T) {
	d := domain.DiskSettings{
		Volumes: []domain.DiskVolume{{Name: "f", Path: "/", MinFreeGiB: 5}, {Name: "c", Path: "/mnt/c"}},
		Roots:   []domain.DiskRoot{{Name: "a", Path: "/a", Volume: "f"}, {Name: "b", Path: "/mnt/c/b", Volume: "c"}},
	}
	if _, ok := d.Tier(); ok {
		t.Error("off by default")
	}
	d.Tiering = domain.DiskTiering{Enabled: true, FastRoot: "a", ColdRoot: "b"}
	p, ok := d.Tier()
	if !ok || p.Settle != 15*time.Minute || p.FastVol.Name != "f" || p.Cold.Path != "/mnt/c/b" {
		t.Errorf("plan %+v %v", p, ok)
	}
	if err := d.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
}

// Every way a job names a model maps to a path relative to the fast root: relative, as the
// engine's container sees it, or as the host has it; a path outside both is no need.
func TestEngineModelPathsAbsolute(t *testing.T) {
	e := &domain.EngineSettings{ModelsRootHost: "/srv/models", ContainerModels: "/models", ModelFlags: []string{"--model", "--draft-model"}, EnvPathVars: []string{"MODEL_FILE"}}
	spec := domain.ServerSpec{
		Flags: map[string]domain.FlagEdit{
			"--model":       {Value: "/models/fam1/q4/model.gguf"},  // the container's path
			"--draft-model": {Value: "/srv/models/fam2/draft.gguf"}, // the host's path
		},
		Env: map[string]string{"MODEL_FILE": "/elsewhere/x.bin"}, // under neither root
	}
	got := domain.EngineModelPaths(e, spec)
	if want := []string{"fam1/q4/model.gguf", "fam2/draft.gguf"}; !reflect.DeepEqual(got, want) {
		t.Errorf("paths: %v, want %v", got, want)
	}
}

func TestTierServerPaths(t *testing.T) {
	plan := domain.TierPlan{Fast: domain.DiskRoot{Name: "models", Path: "/home/u/gufo/models"}, Baseline: domain.ModelsMount{Host: "/home/u/gufo/models", Container: "/models"}}
	flag := func(v string) domain.FlagEdit { return domain.FlagEdit{Value: v} }
	cases := []struct {
		name string
		spec domain.ServerSpec
		want []string
	}{
		{"container path", domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/models/caveling-2-mini/q4_k_m-ec4b4b4/Caveling-2-Mini-Q4_K_M.gguf")}},
			[]string{"caveling-2-mini/q4_k_m-ec4b4b4/Caveling-2-Mini-Q4_K_M.gguf"}},
		{"host path", domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/home/u/gufo/models/a/b.gguf")}}, []string{"a/b.gguf"}},
		{"two flags and an environment value, repeats once", domain.ServerSpec{
			Flags:       map[string]domain.FlagEdit{"-m": flag("/models/a/b.gguf"), "-md": flag("/models/a/b.gguf"), "--mmproj": flag("/models/a/proj.gguf")},
			Environment: map[string]domain.FlagEdit{"DRAFT": flag("/models/c/d.gguf")}},
			[]string{"a/b.gguf", "a/proj.gguf", "c/d.gguf"}},
		{"split set: the first shard names the set", domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/models/big/Q4/m-00001-of-00003.gguf")}}, []string{"big/Q4/m-00001-of-00003.gguf"}},
		{"outside every root, numbers and relative values", domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/etc/passwd"), "-c": flag("4096"), "--x": flag("models/a")}}, []string{}},
		{"the root itself and a dot-dot", domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/models"), "-md": flag("/models/../etc/x")}}, []string{}},
		{"bare and removed flags", domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": {Bare: true, Value: "/models/a"}, "-md": {Remove: true, Value: "/models/b"}}}, []string{}},
	}
	for _, c := range cases {
		if got := domain.TierServerPaths(plan, c.spec); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// the server's models root is a directory inside the fast root: its paths keep that prefix
	plan.Baseline = domain.ModelsMount{Host: "/home/u/gufo/models/sub", Container: "/models"}
	if got := domain.TierServerPaths(plan, domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/models/a/b.gguf")}}); !reflect.DeepEqual(got, []string{"sub/a/b.gguf"}) {
		t.Errorf("a root inside the fast root: %v", got)
	}
	// its models root is on another disk: its models are not tiered
	plan.Baseline = domain.ModelsMount{Host: "/data/models", Container: "/models"}
	if got := domain.TierServerPaths(plan, domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/models/a/b.gguf")}}); len(got) != 0 {
		t.Errorf("another disk: %v", got)
	}
	// no mount known: only host paths map
	plan.Baseline = domain.ModelsMount{}
	if got := domain.TierServerPaths(plan, domain.ServerSpec{Flags: map[string]domain.FlagEdit{"-m": flag("/models/a/b.gguf")}}); len(got) != 0 {
		t.Errorf("without container_models: %v", got)
	}
}

func TestMapModelPath(t *testing.T) {
	mounts := []domain.ModelsMount{{Host: "/home/u/models", Container: "/models"}, {Host: "/home/u/models/extra", Container: "/more/"}}
	for in, want := range map[string]string{
		"/models/a/b.gguf":        "a/b.gguf",
		"/home/u/models/a/b.gguf": "a/b.gguf",
		"/more/c.gguf":            "extra/c.gguf",
		"/models//a/./b.gguf":     "a/b.gguf",
		"/models":                 "",
		"/models/":                "",
		"/models/../etc/x":        "",
		"/modelsx/a":              "",
		"/home/u/modelsx/a":       "",
		"/elsewhere/a":            "",
		"a/b.gguf":                "",
		"":                        "",
	} {
		rel, ok := domain.MapModelPath("/home/u/models", mounts, in)
		if rel != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", in, rel, ok, want)
		}
	}
}

func TestNormalizeKeep(t *testing.T) {
	got := domain.NormalizeKeep("/home/u/gufo/models", []string{"/home/u/gufo/models/qwen3.8-27b", "q4//x/", "/home/u/gufo/models/a/../b", "/etc", "../x", "a/../../x"})
	if want := []string{"qwen3.8-27b", "q4/x"}; !reflect.DeepEqual(got, want) {
		t.Errorf("keep: %v, want %v", got, want)
	}
}

func TestTierMoveLimit(t *testing.T) {
	var p domain.TierPlan
	if got := p.MoveLimit(1 << 20); got != domain.TierMinMoveLimit {
		t.Errorf("small unit: %v", got)
	}
	// 266 GiB at the default 10 MiB/s is 27238.4 s
	if got := p.MoveLimit(266 << 30); got.Round(100*time.Millisecond) != 27238400*time.Millisecond {
		t.Errorf("266 GiB: %v", got)
	}
	p.MinRate = 100 << 20
	if got := p.MoveLimit(266 << 30); got.Round(time.Second) != 2724*time.Second {
		t.Errorf("266 GiB at 100 MiB/s: %v", got)
	}
	if p.StallAfter() != 10*time.Minute {
		t.Errorf("default stall: %v", p.StallAfter())
	}
}
