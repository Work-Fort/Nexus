package machine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The fake machine's disks are files in its root:
//
//	disk_free.json  {"<path>": {"size_bytes": n, "used_bytes": n, "free_bytes": n}, ...}
//	disk_scan.json  {"<root path>": <a ModelRootScan>, ...}
//	hold.scan       while it exists a scan waits (a test can then ask for a second one)
//	scans           one line per scan that started
//
// An entry may have "dir": the path of a directory on this host; what is used is then the
// size of the files under it, and free is size_bytes less that (a volume that the models of
// a test fill). An entry {"not_mounted": true} is a volume that is not mounted. A path that is not in the file is unreadable (a volume with that path is "unknown"; a
// model root, an error).

func (m *Fake) readJSON(name string, into any) error {
	b, err := os.ReadFile(m.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%w: %s: %v", domain.ErrMachine, name, err)
	}
	return nil
}

// Free answers from disk_free.json.
func (m *Fake) Free(_ context.Context, paths []string) ([]domain.VolumeFree, error) {
	var table map[string]struct {
		domain.VolumeFree
		Dir string `json:"dir"`
	}
	if err := m.readJSON("disk_free.json", &table); err != nil {
		return nil, err
	}
	out := make([]domain.VolumeFree, len(paths))
	for i, p := range paths {
		e, ok := table[p]
		if !ok {
			out[i] = domain.VolumeFree{Path: p, Error: "unreadable"}
			continue
		}
		v := e.VolumeFree
		v.Path = p
		if e.Dir != "" && !v.NotMounted {
			used, _ := dirBytes(e.Dir)
			v.UsedBytes, v.FreeBytes = used, v.SizeBytes-used
		}
		out[i] = v
	}
	return out, nil
}

// Scan answers from disk_scan.json, after hold.scan is gone.
func (m *Fake) Scan(ctx context.Context, roots []string) ([]domain.ModelRootScan, error) {
	m.appendLine("scans", "scan") // counted when it starts, so a test can see one that is held
	for {
		if _, err := os.Stat(m.path("hold.scan")); err != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	var table map[string]domain.ModelRootScan
	if err := m.readJSON("disk_scan.json", &table); err != nil {
		return nil, err
	}
	out := make([]domain.ModelRootScan, len(roots))
	for i, r := range roots {
		s, ok := table[r]
		if !ok {
			out[i] = domain.ModelRootScan{Path: r, Models: []domain.ModelScan{}, Error: "not a directory"}
			continue
		}
		s.Path = r
		if s.Models == nil {
			s.Models = []domain.ModelScan{}
		}
		if s.Partials.Largest == nil {
			s.Partials.Largest = []domain.PartialFile{}
		}
		out[i] = s
	}
	return out, nil
}
