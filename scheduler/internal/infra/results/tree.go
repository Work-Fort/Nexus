// SPDX-License-Identifier: Apache-2.0
package results

import (
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// TreeEntry is an entry of a job's results that a store without directories knows by its path.
type TreeEntry struct {
	Path     string
	Kind     string // domain.OutputFile, or another kind for what has no content
	Size     int64
	Modified time.Time
}

// FindInTree returns the index of the entry rel names, or -1 for a directory: one that has an
// entry of its own, or one that only the paths of its files show. What a job's directory on
// disk refuses is refused here too: a link, and a path through a file.
func FindInTree(entries []TreeEntry, rel string) (int, error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return 0, err
	}
	if len(entries) == 0 {
		return 0, domain.ErrNotFound
	}
	dir := rel == "."
	for i, e := range entries {
		switch {
		case e.Kind == domain.OutputDir:
			dir = dir || domain.InDir(e.Path, rel)
		case e.Path == rel && e.Kind == domain.OutputLink, e.Path != rel && domain.InDir(rel, e.Path):
			return 0, domain.ErrOutputPath
		case e.Path == rel:
			return i, nil
		default:
			dir = dir || domain.InDir(e.Path, rel)
		}
	}
	if !dir {
		return 0, domain.ErrNotFound
	}
	return -1, nil
}

// StatTree implements domain.OutputStore's Stat over entries.
func StatTree(entries []TreeEntry, rel string) (domain.OutputEntry, error) {
	i, err := FindInTree(entries, rel)
	if err != nil {
		return domain.OutputEntry{}, err
	}
	out := domain.OutputEntry{Name: path.Base(path.Clean(rel)), Kind: domain.OutputDir}
	if i >= 0 {
		out.Kind, out.Size, out.Modified = entries[i].Kind, entries[i].Size, entries[i].Modified
		return out, nil
	}
	for _, e := range entries {
		if domain.InDir(e.Path, path.Clean(rel)) && e.Modified.After(out.Modified) {
			out.Modified = e.Modified
		}
	}
	return out, nil
}

// ListTree implements domain.OutputStore's List over entries.
func ListTree(entries []TreeEntry, rel string, limit int) ([]domain.OutputEntry, bool, error) {
	i, err := FindInTree(entries, rel)
	if err != nil {
		return nil, false, err
	}
	if i >= 0 {
		return nil, false, domain.ErrOutputPath
	}
	prefix := ""
	if rel = path.Clean(rel); rel != "." {
		prefix = rel + "/"
	}
	byName := map[string]domain.OutputEntry{}
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Path, prefix)
		if !ok || e.Path == "." {
			continue
		}
		name, _, sub := strings.Cut(rest, "/")
		o := domain.OutputEntry{Name: name, Kind: e.Kind, Size: e.Size, Modified: e.Modified}
		if sub {
			o.Kind, o.Size = domain.OutputDir, 0
		}
		if old := byName[name]; old.Modified.After(o.Modified) {
			o.Modified = old.Modified
		}
		byName[name] = o
	}
	return listing(byName, limit)
}

// listing sorts the entries of a directory by name and cuts them at limit.
func listing(byName map[string]domain.OutputEntry, limit int) ([]domain.OutputEntry, bool, error) {
	var out []domain.OutputEntry
	for _, e := range byName {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}
