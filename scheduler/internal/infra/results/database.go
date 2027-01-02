// SPDX-License-Identifier: Apache-2.0
package results

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Database serves the results of ended jobs that Archive moved to the database. To a reader
// a job looks like the directory it had.
type Database struct{ Blobs domain.BlobStore }

var (
	_ domain.OutputStore    = Database{}
	_ domain.ArtifactReader = Database{}
	_ domain.SpanSource     = Database{}
)

// tree lists what is stored of a job; the two slices go together.
func (d Database) tree(ctx context.Context, jobID string) ([]domain.BlobFile, []TreeEntry, error) {
	if !domain.ValidID(jobID) {
		return nil, nil, domain.ErrOutputPath
	}
	files, err := d.Blobs.BlobFiles(ctx, domain.BlobResults, jobID)
	if err != nil {
		return nil, nil, err
	}
	entries := make([]TreeEntry, len(files))
	for i, f := range files {
		entries[i] = TreeEntry{Path: f.Path, Kind: f.Kind, Size: f.Blob.Size, Modified: f.Modified}
	}
	return files, entries, nil
}

// file finds a file with content.
func (d Database) file(ctx context.Context, jobID, rel string) (domain.BlobFile, error) {
	if _, err := cleanRel(rel); err != nil {
		return domain.BlobFile{}, err
	}
	files, entries, err := d.tree(ctx, jobID)
	if err != nil {
		return domain.BlobFile{}, err
	}
	i, err := FindInTree(entries, rel)
	if err != nil {
		return domain.BlobFile{}, err
	}
	if i < 0 || files[i].Kind != domain.OutputFile {
		return domain.BlobFile{}, domain.ErrOutputPath
	}
	return files[i], nil
}

// Stat implements domain.OutputStore.
func (d Database) Stat(ctx context.Context, jobID, rel string) (domain.OutputEntry, error) {
	if _, err := cleanRel(rel); err != nil {
		return domain.OutputEntry{}, err
	}
	_, entries, err := d.tree(ctx, jobID)
	if err != nil {
		return domain.OutputEntry{}, err
	}
	return StatTree(entries, rel)
}

// List implements domain.OutputStore.
func (d Database) List(ctx context.Context, jobID, rel string, limit int) ([]domain.OutputEntry, bool, error) {
	if _, err := cleanRel(rel); err != nil {
		return nil, false, err
	}
	_, entries, err := d.tree(ctx, jobID)
	if err != nil {
		return nil, false, err
	}
	return ListTree(entries, rel, limit)
}

// Read implements domain.OutputStore.
func (d Database) Read(ctx context.Context, jobID, rel string, q domain.OutputQuery) (domain.OutputRead, error) {
	if err := CheckQuery(rel, q); err != nil {
		return domain.OutputRead{}, err
	}
	f, err := d.file(ctx, jobID, rel)
	if err != nil {
		return domain.OutputRead{}, err
	}
	if q.Decompress {
		zr, err := zstd.NewReader(OpenBlob(ctx, d.Blobs, f.Blob), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return domain.OutputRead{}, err
		}
		defer zr.Close()
		return ReadUnpacked(zr, q)
	}
	return ReadPlain(f.Blob.Size, q, func(off, n int64) ([]byte, error) {
		b, err := d.Blobs.ReadBlob(ctx, f.Blob.ID, off, n)
		if err == nil && int64(len(b)) != n {
			err = fmt.Errorf("%s is shorter than recorded", f.Path)
		}
		return b, err
	})
}

// OpenFile implements domain.ArtifactReader.
func (d Database) OpenFile(ctx context.Context, jobID, rel string) (io.ReadCloser, int64, error) {
	f, err := d.file(ctx, jobID, rel)
	if err != nil {
		return nil, 0, err
	}
	return io.NopCloser(OpenBlob(ctx, d.Blobs, f.Blob)), f.Blob.Size, nil
}

// RemoveDir implements domain.ArtifactReader.
func (d Database) RemoveDir(ctx context.Context, jobID, rel string) error {
	rel, err := cleanRel(rel)
	if err != nil || rel == "." || !domain.ValidID(jobID) {
		return domain.ErrOutputPath
	}
	_, err = d.Blobs.RemoveBlobFiles(ctx, domain.BlobResults, jobID, rel)
	return err
}

// ReadSpans implements domain.SpanSource. dir is <root>/<job>/<step>.
func (d Database) ReadSpans(ctx context.Context, dir string, skip func(string) bool, fn func(string, map[string]any)) error {
	jobID, step := path.Base(path.Dir(dir)), path.Base(dir)
	files, _, err := d.tree(ctx, jobID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, f := range files {
		base, in := strings.CutPrefix(f.Path, step+"/spans/")
		name, isJSON := strings.CutSuffix(base, ".json")
		if !in || !isJSON || strings.Contains(name, "/") || f.Kind != domain.OutputFile || f.Blob.Size == 0 || f.Blob.Size > maxSpanBytes || skip(name) {
			continue
		}
		b, err := d.Blobs.ReadBlob(ctx, f.Blob.ID, 0, f.Blob.Size)
		if err != nil {
			return err
		}
		var raw map[string]any
		if json.Unmarshal(b, &raw) == nil && raw != nil {
			fn(name, raw)
		}
	}
	return nil
}

// ReadProgress implements domain.SpanSource.
func (d Database) ReadProgress(ctx context.Context, dir string) ([]byte, time.Time, bool) {
	f, err := d.file(ctx, path.Base(path.Dir(dir)), path.Base(dir)+"/"+domain.ProgressFile)
	if err != nil || f.Blob.Size > domain.MaxProgressBytes {
		return nil, time.Time{}, false
	}
	b, err := d.Blobs.ReadBlob(ctx, f.Blob.ID, 0, f.Blob.Size)
	return b, f.Modified, err == nil
}

// RequestPause implements domain.SpanSource: only ended jobs are here.
func (Database) RequestPause(context.Context, string, time.Time, string) error {
	return errors.New("a step of an ended job cannot be paused")
}

// ClearPause implements domain.SpanSource.
func (Database) ClearPause(context.Context, string) error { return nil }

// blobPage is how much of a blob its reader holds.
const blobPage = 1 << 20

// blobReader reads a blob page by page and checks its digest at the end.
type blobReader struct {
	ctx   context.Context
	store domain.BlobStore
	blob  domain.Blob
	pos   int64
	page  bytes.Reader
	sum   hash.Hash
}

// OpenBlob reads b from its start. It holds no connection between two reads; content that is
// not the recorded one ends in an error, not in io.EOF.
func OpenBlob(ctx context.Context, store domain.BlobStore, b domain.Blob) io.Reader {
	return &blobReader{ctx: ctx, store: store, blob: b, sum: sha256.New()}
}

func (r *blobReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.page.Len() == 0 {
		if r.pos == r.blob.Size {
			if hex.EncodeToString(r.sum.Sum(nil)) != r.blob.SHA256 {
				return 0, errors.New("stored content does not have the recorded digest")
			}
			return 0, io.EOF
		}
		data, err := r.store.ReadBlob(r.ctx, r.blob.ID, r.pos, min(blobPage, r.blob.Size-r.pos))
		if err != nil {
			return 0, err
		}
		if len(data) == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		_, _ = r.sum.Write(data)
		r.pos += int64(len(data))
		r.page.Reset(data)
	}
	return r.page.Read(p)
}
