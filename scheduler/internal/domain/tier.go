package domain

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// Tiering moves models between the fast models disk and cold storage by itself (see README,
// "Disk", "Tiering"). A unit is what moves: the entry at a fixed depth under a model root
// (by default the top-level entry, a file or a directory), or a file above that depth.

// Names of what a copy leaves behind while it runs; the recovery at start-up looks for them.
const (
	TierSuffixTmp = ".nexus-tmp"
	TierSuffixDel = ".nexus-del"
)

// Limits of the tiering settings.
const (
	DefaultTierUnitDepth = 1
	MaxTierUnitDepth     = 3
)

// Error codes of tiering.
const (
	// CodeModelMissing: a model the job needs is on neither disk; the job fails before its
	// server is touched.
	CodeModelMissing = "model_missing"
	// CodeTierFailed: a copy or its check failed while a model was staged.
	CodeTierFailed = "tier_failed"
)

// Directions of a move.
const (
	MoveRetire = "retire" // fast disk to cold storage
	MoveStage  = "stage"  // cold storage to fast disk
)

// DiskTiering is config disk.tiering.
type DiskTiering struct {
	Enabled bool
	// FastRoot and ColdRoot are names of disk.model_roots; each names a volume.
	FastRoot, ColdRoot string
	// UnitDepth is how many path segments make a unit: 1 (the default) for <model>, 2 for
	// <model>/<variant>.
	UnitDepth int
}

// Depth is UnitDepth with its default.
func (t DiskTiering) Depth() int {
	if t.UnitDepth <= 0 {
		return DefaultTierUnitDepth
	}
	return t.UnitDepth
}

// TierPlan is the resolved roots and volumes of an enabled tiering.
type TierPlan struct {
	Fast, Cold       DiskRoot
	FastVol, ColdVol DiskVolume
	Depth            int
}

// Tier returns the roots and volumes tiering works on; ok is false when it is off or the
// settings do not resolve (Validate refuses those).
func (d DiskSettings) Tier() (TierPlan, bool) {
	var p TierPlan
	if !d.Tiering.Enabled {
		return p, false
	}
	find := func(name string) (DiskRoot, DiskVolume, bool) {
		for _, r := range d.Roots {
			if r.Name == name {
				v, ok := d.Volume(r.Volume)
				return r, v, ok
			}
		}
		return DiskRoot{}, DiskVolume{}, false
	}
	var ok1, ok2 bool
	p.Fast, p.FastVol, ok1 = find(d.Tiering.FastRoot)
	p.Cold, p.ColdVol, ok2 = find(d.Tiering.ColdRoot)
	p.Depth = d.Tiering.Depth()
	return p, ok1 && ok2
}

func (d DiskSettings) validateTiering() error {
	t := d.Tiering
	if !t.Enabled {
		return nil
	}
	root := func(key, name string) (DiskRoot, error) {
		for _, r := range d.Roots {
			if r.Name == name {
				if r.Volume == "" {
					return r, fmt.Errorf("disk.tiering.%s: the root %q needs a volume (its free space is the floor)", key, name)
				}
				return r, nil
			}
		}
		return DiskRoot{}, fmt.Errorf("disk.tiering.%s: %q is not one of disk.model_roots", key, name)
	}
	f, err := root("fast_root", t.FastRoot)
	if err != nil {
		return err
	}
	c, err := root("cold_root", t.ColdRoot)
	if err != nil {
		return err
	}
	switch {
	case f.Name == c.Name:
		return fmt.Errorf("disk.tiering: fast_root and cold_root are the same root")
	case f.Volume == c.Volume:
		return fmt.Errorf("disk.tiering: the two roots are on the same volume %q, so moving a model frees nothing", f.Volume)
	case t.UnitDepth < 0 || t.UnitDepth > MaxTierUnitDepth:
		return fmt.Errorf("disk.tiering.unit_depth: a number from 1 to %d", MaxTierUnitDepth)
	}
	return nil
}

// TierUnitOf reduces a path relative to a model root to its unit: its first depth segments
// (all of them when it has fewer). ok is false for a path that is empty, absolute or leaves
// the root.
func TierUnitOf(rel string, depth int) (string, bool) {
	if depth <= 0 {
		depth = DefaultTierUnitDepth
	}
	c := path.Clean(rel)
	if rel == "" || strings.HasPrefix(rel, "/") || c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", false
	}
	segs := strings.Split(c, "/")
	if len(segs) > depth {
		segs = segs[:depth]
	}
	return strings.Join(segs, "/"), true
}

// TierLeftover splits the name of an unfinished copy (kind TierSuffixTmp) or an unfinished
// removal (TierSuffixDel) into the unit it belongs to.
func TierLeftover(rel string) (unit, kind string, ok bool) {
	for _, k := range []string{TierSuffixTmp, TierSuffixDel} {
		if strings.HasSuffix(rel, k) && len(rel) > len(k) {
			return strings.TrimSuffix(rel, k), k, true
		}
	}
	return "", "", false
}

// TierEntry is one unit (or leftover) as the machine lists it.
type TierEntry struct {
	Rel   string    `json:"rel"` // relative to the root
	Bytes int64     `json:"bytes"`
	Dir   bool      `json:"dir"`
	Mtime time.Time `json:"mtime"`
}

// ModelMover copies, checks and removes models on the machine, behind a vendor-neutral
// port. Paths are absolute and clean; rel is relative to its root and has no "..". Nothing
// here chooses what to move.
type ModelMover interface {
	// Units lists the units under root: the entries exactly depth levels down and the files
	// above that, leftovers included, unreadable entries left out.
	Units(ctx context.Context, root string, depth int) ([]TierEntry, error)
	// Copy copies srcRoot/rel to dstRoot/rel+TierSuffixTmp (a leftover of an earlier try is
	// removed first, the parent directories are made) and keeps times and modes. It never
	// touches dstRoot/rel.
	Copy(ctx context.Context, srcRoot, dstRoot, rel string) error
	// Manifest is the check of a unit: one NUL-ended record "<relative path>\t<size>\t<sha256>"
	// for each file ("<relative path>\tL\t<target>" for a symbolic link), in byte order of the
	// path (a file unit has the single path "."). The two sides of a copy agree when their
	// manifests are equal. An unreadable entry is an error.
	Manifest(ctx context.Context, path string) (string, error)
	// Rename renames a path; it fails when the target exists.
	Rename(ctx context.Context, from, to string) error
	// Remove deletes root/rel and then the parent directories that are left empty, below root.
	Remove(ctx context.Context, root, rel string) error
	// Size is the number of bytes under a path (0 when it is not there yet).
	Size(ctx context.Context, path string) (int64, error)
}

// ModelMove is one move, as a job records it.
type ModelMove struct {
	Unit      string    `json:"unit"`
	Direction string    `json:"direction"` // MoveRetire or MoveStage
	Bytes     int64     `json:"bytes"`
	Seconds   float64   `json:"seconds"`
	At        time.Time `json:"at"`
	Why       string    `json:"why,omitempty"`
	// Skipped says why a retire did not go through (the cold copy differs, the check failed);
	// the unit stayed where it was.
	Skipped string `json:"skipped,omitempty"`
}

// Staging is what a job shows while its models are prepared: the job stays installing, with
// this as its phase. Done and Total are bytes of the copy under way.
type Staging struct {
	Phase string    `json:"phase"` // "preparing"
	Text  string    `json:"text"`  // "staging <unit> (stage)", "retiring <unit>"
	Unit  string    `json:"unit,omitempty"`
	Since time.Time `json:"since"`
	Done  int64     `json:"done_bytes,omitempty"`
	Total int64     `json:"total_bytes,omitempty"`
}

// EngineModelUnits lists the units on the models root that a job's engine settings need:
// the values of the model flags, the path variables and the path keys of the config (the
// base merged with the job's), and the job's models directory. Sorted, without repeats.
func EngineModelUnits(e *EngineSettings, s ServerSpec, depth int) []string {
	if e == nil {
		return nil
	}
	set := map[string]bool{}
	add := func(rel string) {
		if rel == "" {
			return
		}
		if u, ok := TierUnitOf(rel, depth); ok {
			set[u] = true
		}
	}
	under := func(rel string) string { // a value is relative to the job's models dir when that is mounted
		if e.JobDirMount() && s.ModelsDir != "" {
			return path.Join(s.ModelsDir, rel)
		}
		return rel
	}
	if e.JobDirMount() {
		for _, d := range EngineDirs(e, s) {
			add(d)
		}
	}
	for _, name := range e.ModelFlags {
		if f, ok := s.Flags[name]; ok && !f.Bare && !f.Remove {
			add(under(f.Value))
		}
	}
	for _, name := range e.EnvPathVars {
		if v, ok := s.Env[name]; ok {
			add(under(v))
		}
	}
	if len(e.ConfigPathKeys) > 0 {
		for _, leaf := range ConfigLeaves(MergeConfig(e.ConfigBase, s.Config)) {
			if v, ok := leaf.Value.(string); ok && e.IsConfigPathKey(leaf.Path) {
				add(under(v))
			}
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// TierCandidates lists the units that may be retired, least recently used first: not hidden,
// not a leftover, not pinned. lastUse holds the stamps the daemon kept; a unit without one is
// as old as its newest change on disk.
func TierCandidates(entries []TierEntry, pinned map[string]bool, lastUse map[string]time.Time) []TierEntry {
	var out []TierEntry
	for _, e := range entries {
		base := path.Base(e.Rel)
		if _, _, left := TierLeftover(e.Rel); left || strings.HasPrefix(base, ".") || pinned[e.Rel] {
			continue
		}
		out = append(out, e)
	}
	used := func(e TierEntry) time.Time {
		if t, ok := lastUse[e.Rel]; ok {
			return t
		}
		return e.Mtime
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := used(out[i]), used(out[j])
		if !a.Equal(b) {
			return a.Before(b)
		}
		return out[i].Rel < out[j].Rel
	})
	return out
}

// ValidTierRel reports whether rel can be moved: a clean relative path without control
// characters, at most 400 bytes.
func ValidTierRel(rel string) bool {
	if rel == "" || len(rel) > 400 || path.Clean(rel) != rel || strings.HasPrefix(rel, "/") || rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
