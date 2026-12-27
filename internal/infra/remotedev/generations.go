// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// FileGenerations is a durable GenerationSource: the last generation handed
// out is written (atomically, synced) to a file before it is returned, so a
// restarted daemon never repeats a generation.
type FileGenerations struct {
	path string
	mu   sync.Mutex
	last uint64
	read bool
}

// NewFileGenerations returns a FileGenerations persisted at path.
func NewFileGenerations(path string) *FileGenerations {
	return &FileGenerations{path: path}
}

// Next returns the next generation after persisting it.
func (g *FileGenerations) Next() (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.read {
		b, err := os.ReadFile(g.path)
		switch {
		case err == nil:
			n, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
			if perr != nil {
				return 0, fmt.Errorf("lease generation file %s: %w", g.path, perr)
			}
			g.last = n
		case !os.IsNotExist(err):
			return 0, err
		}
		g.read = true
	}
	next := g.last + 1
	if err := os.MkdirAll(filepath.Dir(g.path), 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(g.path), ".lease-generation-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(strconv.FormatUint(next, 10)); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), g.path); err != nil {
		return 0, err
	}
	g.last = next
	return next, nil
}
