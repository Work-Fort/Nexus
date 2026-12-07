// Package results reads the span files experiment tools write under a step's result
// directory.
package results

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// maxSpanBytes bounds one span file; larger files are skipped.
const maxSpanBytes = 4 << 20

// Reader implements domain.SpanSource over <dir>/spans/*.json.
type Reader struct{}

var _ domain.SpanSource = Reader{}

// ReadSpans decodes one file at a time. A file that is not yet complete JSON is left for the
// next call.
func (Reader) ReadSpans(ctx context.Context, dir string, skip func(string) bool, fn func(string, map[string]any)) error {
	entries, err := os.ReadDir(filepath.Join(dir, "spans"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() || skip(name) {
			continue
		}
		f, err := os.Open(filepath.Join(dir, "spans", e.Name()))
		if err != nil {
			continue
		}
		var raw map[string]any
		err = json.NewDecoder(io.LimitReader(f, maxSpanBytes)).Decode(&raw)
		_ = f.Close()
		if err != nil || raw == nil {
			continue
		}
		fn(name, raw)
	}
	return nil
}

// ReadProgress returns the content of the progress file in dir and its modification time.
func (Reader) ReadProgress(_ context.Context, dir string) ([]byte, time.Time, bool) {
	name := filepath.Join(dir, domain.ProgressFile)
	st, err := os.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > domain.MaxProgressBytes {
		return nil, time.Time{}, false
	}
	raw, err := os.ReadFile(name)
	return raw, st.ModTime(), err == nil
}

// RequestPause writes the pause request file: the UTC time and the reason, written beside
// it first and moved into place, so a tool never sees half of it.
func (Reader) RequestPause(_ context.Context, dir string, at time.Time, reason string) error {
	body, err := json.Marshal(map[string]string{"at": at.UTC().Format(time.RFC3339), "reason": reason})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+domain.PauseRequestFile+".tmp")
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, domain.PauseRequestFile))
}

// ClearPause removes the pause request file; a file that is not there is fine.
func (Reader) ClearPause(_ context.Context, dir string) error {
	err := os.Remove(filepath.Join(dir, domain.PauseRequestFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
