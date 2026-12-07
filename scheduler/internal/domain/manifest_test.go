package domain_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// sample is the shape of a manifest the operator's own tool wrote: a hidden entry, a link, an
// unknown top-level field, and a file of another unit.
const sample = `{
 "files": {
  ".cache/huggingface/x": {"sha256": "aa", "size": 1},
  "q4/m.gguf": {"sha256": "11", "size": 10},
  "q8/m.gguf": {"sha256": "22", "size": 20, "extra": "kept"}
 },
 "links": {"q4/latest": "m.gguf"},
 "model": "fam",
 "note": {"made": "by hand"},
 "schema": 1,
 "tool": "model_store"
}`

func compact(raw json.RawMessage) string {
	var b bytes.Buffer
	_ = json.Compact(&b, raw)
	return b.String()
}

func TestManifestReadsTheSampleShape(t *testing.T) {
	m, err := domain.ParseManifest([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if m.Model != "fam" || m.Tool != "model_store" || len(m.Files) != 3 || m.Links["q4/latest"] != "m.gguf" {
		t.Fatalf("%+v", m)
	}
	if f, ok := m.File("q4/m.gguf"); !ok || f.SHA256 != "11" || f.Size != 10 {
		t.Errorf("file: %+v %v", f, ok)
	}
	// the hidden entry is there but is never used
	if _, ok := m.File(".cache/huggingface/x"); ok {
		t.Error("hidden entry used")
	}
	if s, ok := m.Sum("q4/latest", "fam/q4/latest"); !ok || s.Link != "m.gguf" {
		t.Errorf("link: %+v", s)
	}
	for _, bad := range []string{`not json`, `{"schema": 2}`, `{"files": []}`} {
		if _, err := domain.ParseManifest([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// no schema at all is an old manifest: read as it is
	if _, err := domain.ParseManifest([]byte(`{"files": {}}`)); err != nil {
		t.Errorf("no schema: %v", err)
	}
}

func TestManifestPartialUpdateKeepsTheRest(t *testing.T) {
	m, _ := domain.ParseManifest([]byte(sample))
	at := time.Now()
	u := domain.TierUnits([]domain.TierFile{{Rel: "fam/q4/m.gguf", Size: 11, Mtime: at}, {Rel: "fam/q4/new.json", Size: 3, Mtime: at}, {Rel: "fam/q8/m.gguf", Size: 20, Mtime: at}})[0]
	if u.Rel != "fam/q4" {
		t.Fatal(u.Rel)
	}
	m.Apply(u, []domain.TierSum{
		{Rel: "fam/q4/m.gguf", Size: 11, SHA256: "33"},
		{Rel: "fam/q4/new.json", Size: 3, SHA256: "44"},
		{Rel: "fam/q4/alias", Link: "m.gguf"},
	}, nil)
	b, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	var files map[string]json.RawMessage
	_ = json.Unmarshal(got["files"], &files)
	// the unit's entries are replaced (m.gguf) or added (new.json); the other unit's entry is
	// byte for byte what it was, with the field nexus does not know; the hidden entry stays
	if compact(files["q8/m.gguf"]) != `{"sha256":"22","size":20,"extra":"kept"}` {
		t.Errorf("other unit's entry changed: %s", files["q8/m.gguf"])
	}
	if f, _ := m.File("q4/m.gguf"); f.SHA256 != "33" || f.Size != 11 {
		t.Errorf("replaced: %+v", f)
	}
	if _, ok := files["q4/new.json"]; !ok {
		t.Error("new entry missing")
	}
	if _, ok := files[".cache/huggingface/x"]; !ok {
		t.Error("hidden entry dropped")
	}
	var links map[string]string
	_ = json.Unmarshal(got["links"], &links)
	// the old link of the unit is gone (it is not in the unit now), the new one is there
	if links["q4/alias"] != "m.gguf" || len(links) != 2 && links["q4/latest"] != "" {
		t.Errorf("links: %v", links)
	}
	if compact(got["note"]) != `{"made":"by hand"}` {
		t.Errorf("unknown field lost: %s", got["note"])
	}
	if m.Tool != "nexus" || string(got["tool"]) != `"nexus"` || string(got["schema"]) != "1" || string(got["model"]) != `"fam"` {
		t.Errorf("header: %s %s %s", got["tool"], got["schema"], got["model"])
	}
	// what is written reads back the same
	again, err := domain.ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := again.Bytes()
	if string(b) != string(b2) {
		t.Errorf("round trip differs:\n%s\n%s", b, b2)
	}
}

func TestManifestRootFileUnit(t *testing.T) {
	model, within := domain.ManifestPath("solo.gguf")
	if model != "solo.gguf" || within != "solo.gguf" || domain.ManifestName(model) != "solo.gguf.sha256.json" {
		t.Errorf("%q %q", model, within)
	}
	if model, within = domain.ManifestPath("fam/q4/m.gguf"); model != "fam" || within != "q4/m.gguf" {
		t.Errorf("%q %q", model, within)
	}
	m := domain.NewManifest("")
	u := domain.TierUnits([]domain.TierFile{{Rel: "solo.gguf", Size: 5}})[0]
	m.Apply(u, []domain.TierSum{{Rel: "solo.gguf", Size: 5, SHA256: "ab"}}, nil)
	if f, ok := m.File("solo.gguf"); !ok || f.SHA256 != "ab" || m.Model != "solo.gguf" {
		t.Errorf("%+v", m)
	}
}

func TestManifestNoCowRoundTrip(t *testing.T) {
	m := domain.NewManifest("fam")
	q4 := domain.TierUnits([]domain.TierFile{{Rel: "fam/q4/a", Size: 1}, {Rel: "fam/q4/sub/b", Size: 1}, {Rel: "fam/q8/c", Size: 1}})[0]
	// the model folder, the variant and a directory in it have the attribute
	m.Apply(q4, []domain.TierSum{{Rel: "fam/q4/a", Size: 1, SHA256: "1"}}, []string{"fam", "fam/q4", "fam/q4/sub"})
	b, _ := m.Bytes()
	back, err := domain.ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.NoCow, []string{".", "q4", "q4/sub"}) {
		t.Fatalf("recorded %v in %s", back.NoCow, b)
	}
	// stage-in of that unit prepares them, the folder first
	if got := back.NoCowDirs(q4); !reflect.DeepEqual(got, []string{"fam", "fam/q4", "fam/q4/sub"}) {
		t.Errorf("dirs: %v", got)
	}
	// the other variant gets the folder only; a second move of q4 without the attribute clears its entries
	q8 := domain.TierUnits([]domain.TierFile{{Rel: "fam/q4/a", Size: 1}, {Rel: "fam/q8/c", Size: 1}})[1]
	if got := back.NoCowDirs(q8); !reflect.DeepEqual(got, []string{"fam"}) {
		t.Errorf("q8 dirs: %v", got)
	}
	back.Apply(q4, []domain.TierSum{{Rel: "fam/q4/a", Size: 1, SHA256: "1"}}, nil)
	if !reflect.DeepEqual(back.NoCow, []string{"."}) {
		t.Errorf("after: %v", back.NoCow)
	}
	// a manifest without the field reads as none
	if none, _ := domain.ParseManifest([]byte(sample)); none.NoCowDirs(q4) != nil {
		t.Error("nocow from nowhere")
	}
}
