package domain_test

import (
	"reflect"
	"testing"
	"time"

	"nexus/internal/domain"
)

func TestTierUnitOf(t *testing.T) {
	for _, c := range []struct {
		rel   string
		depth int
		want  string
		ok    bool
	}{
		{"family/model/file.gguf", 1, "family", true},
		{"family/model/file.gguf", 2, "family/model", true},
		{"some-model.rad", 1, "some-model.rad", true},
		{"some-model.rad", 2, "some-model.rad", true}, // a file above the depth is a unit
		{"a/b", 0, "a", true},                         // 0 is the default depth
		{"a//b/../c", 2, "a/c", true},
		{"", 1, "", false},
		{"/abs/x", 1, "", false},
		{"../x", 1, "", false},
		{"a/../..", 1, "", false},
		{".", 1, "", false},
	} {
		got, ok := domain.TierUnitOf(c.rel, c.depth)
		if got != c.want || ok != c.ok {
			t.Errorf("TierUnitOf(%q, %d) = %q, %v; want %q, %v", c.rel, c.depth, got, ok, c.want, c.ok)
		}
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

func TestEngineModelUnits(t *testing.T) {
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
	got := domain.EngineModelUnits(e, spec, 1)
	want := []string{"basefam", "fam1", "fam2", "fam3", "fam4"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("depth 1: %v, want %v", got, want)
	}
	got = domain.EngineModelUnits(e, spec, 2)
	want = []string{"basefam/base.bin", "fam1/q4", "fam2/draft.gguf", "fam3/w.bin", "fam4/m.bin"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("depth 2: %v, want %v", got, want)
	}
	// a job's config replaces the base's value at the same path
	spec.Config = map[string]any{"models": map[string]any{"base": map[string]any{"path": "other/x.bin"}}}
	got = domain.EngineModelUnits(e, spec, 1)
	if !reflect.DeepEqual(got, []string{"fam1", "fam2", "fam3", "other"}) {
		t.Errorf("merged: %v", got)
	}
	// bare and removed flags need nothing; no settings need nothing
	spec.Flags = map[string]domain.FlagEdit{"--model": {Bare: true}, "--draft-model": {Remove: true}}
	spec.Env, spec.Config = nil, nil
	if got := domain.EngineModelUnits(e, spec, 1); !reflect.DeepEqual(got, []string{"basefam"}) {
		t.Errorf("bare: %v", got)
	}
	if domain.EngineModelUnits(nil, spec, 1) != nil {
		t.Error("nil settings")
	}
}

func TestEngineModelUnitsJobDir(t *testing.T) {
	e := engineFixture()
	e.ModelsMount = domain.MountJobDir
	e.ExtraMounts = []domain.ExtraMount{{From: "extra", To: "/extra"}}
	spec := domain.ServerSpec{ModelsDir: "famx/variant", Env: map[string]string{"MODEL_FILE": "w.bin"}}
	got := domain.EngineModelUnits(e, spec, 2)
	want := []string{"famx/variant"}
	// the whole models dir is mounted, so it is needed whatever the paths under it say
	if !reflect.DeepEqual(got, want) {
		t.Errorf("job dir: %v, want %v", got, want)
	}
	if got := domain.EngineModelUnits(e, spec, 1); !reflect.DeepEqual(got, []string{"famx"}) {
		t.Errorf("job dir depth 1: %v", got)
	}
}

func TestTierCandidates(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 1, 1, h, 0, 0, 0, time.UTC) }
	entries := []domain.TierEntry{
		{Rel: "old", Mtime: at(1)},
		{Rel: "mid", Mtime: at(5)},
		{Rel: "new", Mtime: at(9)},
		{Rel: "pinned", Mtime: at(0)},
		{Rel: ".cache", Mtime: at(0)},
		{Rel: "half" + domain.TierSuffixTmp, Mtime: at(0)},
		{Rel: "gone" + domain.TierSuffixDel, Mtime: at(0)},
		{Rel: "fam/.hidden", Mtime: at(0)},
		{Rel: "tie-b", Mtime: at(7)},
		{Rel: "tie-a", Mtime: at(7)},
	}
	// "new" was used long after its files changed: the stamp wins over the mtime
	use := map[string]time.Time{"new": at(11), "old": at(8)}
	got := domain.TierCandidates(entries, map[string]bool{"pinned": true}, use)
	var names []string
	for _, e := range got {
		names = append(names, e.Rel)
	}
	want := []string{"mid", "tie-a", "tie-b", "old", "new"}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("order: %v, want %v", names, want)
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
	if !ok || p.Depth != 1 || p.FastVol.Name != "f" || p.Cold.Path != "/mnt/c/b" {
		t.Errorf("plan %+v %v", p, ok)
	}
	if err := d.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
}
