package domain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// The manifest of a model in cold storage: <cold root>/<top-level name>.sha256.json, beside the
// model folder (a root-level file has one named after the file). It lists the sha256 and size
// of the files and the symbolic links of the model, so a copy is checked without reading the
// original again:
//
//	{"files": {"<path in the model folder>": {"sha256": "<hex>", "size": <bytes>}},
//	 "links": {"<path>": "<target>"}, "model": "<name>", "nocow": ["<directory>"],
//	 "schema": 1, "tool": "model_store"}
//
// The file may come from another tool: whatever nexus does not know is kept as it is, and a
// move of one unit changes only the entries under that unit's paths.

// Manifest constants.
const (
	ManifestSuffix = ".sha256.json"
	ManifestSchema = 1
	// ManifestTool is what nexus writes into "tool" when it last wrote the file.
	ManifestTool = "nexus"
)

// ManifestFile is the check of one file in a manifest.
type ManifestFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ModelManifest is a manifest file in memory.
type ModelManifest struct {
	Model string
	Tool  string
	// Files are the entries as they were read (raw, so those that are not touched are written
	// back as they were); Links are symbolic links; NoCow are directories (relative to the
	// model folder, "." for the folder itself) with the no-copy-on-write attribute.
	Files map[string]json.RawMessage
	Links map[string]string
	NoCow []string
	extra map[string]json.RawMessage
}

// NewManifest is an empty manifest for a model.
func NewManifest(model string) *ModelManifest {
	return &ModelManifest{Model: model, Files: map[string]json.RawMessage{}, Links: map[string]string{}}
}

// ManifestName is the file name of the manifest of a model.
func ManifestName(model string) string { return model + ManifestSuffix }

// ManifestPath splits a path relative to a root into the model it belongs to and its path in
// the model folder (a root-level file is its own model, its path its own name).
func ManifestPath(rel string) (model, within string) {
	m, rest, ok := strings.Cut(rel, "/")
	if !ok {
		return rel, rel
	}
	return m, rest
}

// ParseManifest reads a manifest file. Entries with a hidden part (.cache/...) are kept but
// never used.
func ParseManifest(data []byte) (*ModelManifest, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("the manifest is not JSON: %v", err)
	}
	m := NewManifest("")
	take := func(key string, into any) error {
		raw, ok := top[key]
		if !ok {
			return nil
		}
		delete(top, key)
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("the manifest's %q is not what it should be: %v", key, err)
		}
		return nil
	}
	for _, k := range []struct {
		key  string
		into any
	}{{"files", &m.Files}, {"links", &m.Links}, {"model", &m.Model}, {"tool", &m.Tool}, {"nocow", &m.NoCow}} {
		if err := take(k.key, k.into); err != nil {
			return nil, err
		}
	}
	var schema json.RawMessage
	if raw, ok := top["schema"]; ok {
		schema = raw
	}
	delete(top, "schema")
	if schema != nil {
		var n int
		if err := json.Unmarshal(schema, &n); err != nil || n != ManifestSchema {
			return nil, fmt.Errorf("the manifest has schema %s; only %d is known", string(schema), ManifestSchema)
		}
	}
	if m.Files == nil {
		m.Files = map[string]json.RawMessage{}
	}
	if m.Links == nil {
		m.Links = map[string]string{}
	}
	m.extra = top
	return m, nil
}

// Bytes is the file's content: keys in order, indented.
func (m *ModelManifest) Bytes() ([]byte, error) {
	top := map[string]any{}
	for k, v := range m.extra {
		top[k] = v
	}
	top["files"] = m.Files
	top["links"] = m.Links
	top["model"] = m.Model
	top["schema"] = ManifestSchema
	top["tool"] = m.Tool
	if len(m.NoCow) > 0 {
		nc := append([]string(nil), m.NoCow...)
		sort.Strings(nc)
		top["nocow"] = nc
	}
	b, err := json.MarshalIndent(top, "", " ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// File returns the entry for a path in the model folder.
func (m *ModelManifest) File(within string) (ManifestFile, bool) {
	raw, ok := m.Files[within]
	if !ok || TierHidden(within) {
		return ManifestFile{}, false
	}
	var f ManifestFile
	if json.Unmarshal(raw, &f) != nil || f.SHA256 == "" {
		return ManifestFile{}, false
	}
	return f, true
}

// Sum is the TierSum a manifest holds for a path of a model folder, named rel; ok is false when
// the manifest has no usable entry for it.
func (m *ModelManifest) Sum(within, rel string) (TierSum, bool) {
	if l, ok := m.Links[within]; ok && !TierHidden(within) {
		return TierSum{Rel: rel, Link: l}, true
	}
	f, ok := m.File(within)
	if !ok {
		return TierSum{}, false
	}
	return TierSum{Rel: rel, Size: f.Size, SHA256: f.SHA256}, true
}

// Apply records a moved unit: the sums of its files (keyed by their path relative to the root)
// and the directories of it that have the no-copy-on-write attribute (relative to the root).
// Only the entries under the unit's paths change: the unit's files, or for a directory unit
// everything below it that is not hidden. Everything else stays as it was.
func (m *ModelManifest) Apply(u TierUnit, sums []TierSum, nocow []string) {
	model, _ := ManifestPath(u.Rel)
	m.Model = model
	m.Tool = ManifestTool
	inUnit := func(within string) bool {
		if TierHidden(within) {
			return false
		}
		rel := within
		if strings.Contains(u.Rel, "/") || u.Dir {
			rel = model + "/" + within
		}
		if u.Dir {
			return rel == u.Rel || strings.HasPrefix(rel, u.Rel+"/")
		}
		for _, f := range u.Files {
			if f == rel {
				return true
			}
		}
		return false
	}
	for k := range m.Files {
		if inUnit(k) {
			delete(m.Files, k)
		}
	}
	for k := range m.Links {
		if inUnit(k) {
			delete(m.Links, k)
		}
	}
	for _, s := range sums {
		_, within := ManifestPath(s.Rel)
		if s.Link != "" {
			m.Links[within] = s.Link
			continue
		}
		b, _ := json.Marshal(ManifestFile{SHA256: s.SHA256, Size: s.Size})
		m.Files[within] = b
	}
	kept := m.NoCow[:0:0]
	for _, d := range m.NoCow {
		if !inUnit(d) && !(d == "." && u.Dir && u.Rel == model) {
			kept = append(kept, d)
		}
	}
	for _, d := range nocow {
		_, within := ManifestPath(d)
		if d == model {
			within = "."
		}
		kept = append(kept, within)
	}
	seen := map[string]bool{}
	m.NoCow = m.NoCow[:0:0]
	for _, d := range kept {
		if !seen[d] {
			seen[d] = true
			m.NoCow = append(m.NoCow, d)
		}
	}
}

// NoCowDirs returns the no-copy-on-write directories the manifest holds for a unit, relative
// to the root: those at or below the unit's directory (all for a unit that is the whole model).
func (m *ModelManifest) NoCowDirs(u TierUnit) []string {
	model, _ := ManifestPath(u.Rel)
	var out []string
	for _, d := range m.NoCow {
		if TierHidden(d) && d != "." {
			continue
		}
		rel := model
		if d != "." {
			rel = model + "/" + d
		}
		if u.Dir && (rel == u.Rel || strings.HasPrefix(rel, u.Rel+"/") || (rel == model && strings.HasPrefix(u.Rel, model+"/"))) {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}
