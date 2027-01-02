// SPDX-License-Identifier: Apache-2.0
package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.BlobStore = (*Store)(nil)

const (
	// blobChunk is how much content one row, and one transaction, holds.
	blobChunk = 1 << 20
	// dropSpan is how much content one transaction deletes.
	dropSpan = 64 * blobChunk
)

// WriteBlob implements domain.BlobStore.
func (s *Store) WriteBlob(ctx context.Context, r io.Reader, limit int64) (b domain.Blob, err error) {
	id := rand.Text()
	defer func() {
		if err != nil {
			err = fmt.Errorf("store content: %w", err)
			if b.Size > 0 {
				err = errors.Join(err, s.DropBlobs(context.WithoutCancel(ctx), id))
			}
			b = domain.Blob{}
		}
	}()
	h := sha256.New()
	buf := make([]byte, blobChunk)
	for {
		n, rerr := io.ReadFull(r, buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			return b, rerr
		}
		if b.Size+int64(n) > limit {
			return b, domain.ErrBlobTooLarge
		}
		if n > 0 {
			if _, err := s.db.ExecContext(ctx, "INSERT INTO blob_chunks (blob_id, start_offset, data) VALUES (?, ?, ?)", id, b.Size, buf[:n]); err != nil {
				return b, err
			}
			_, _ = h.Write(buf[:n])
			b.ID, b.Size = id, b.Size+int64(n)
		}
		if rerr != nil {
			b.SHA256 = hex.EncodeToString(h.Sum(nil))
			return b, nil
		}
	}
}

// ReadBlob implements domain.BlobStore. Each chunk is a query of its own, so that a slow
// reader never holds a connection (SQLite has one).
func (s *Store) ReadBlob(ctx context.Context, id string, off, n int64) ([]byte, error) {
	var out []byte
	for pos := off; pos < off+n; {
		var start int64
		var data []byte
		err := s.db.QueryRowContext(ctx, `SELECT start_offset, data FROM blob_chunks WHERE blob_id = ? AND start_offset <= ?
			ORDER BY start_offset DESC LIMIT 1`, id, pos).Scan(&start, &data)
		if errors.Is(err, sql.ErrNoRows) {
			err = domain.ErrNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("read content: %w", err)
		}
		skip := pos - start
		if skip >= int64(len(data)) {
			break // the end
		}
		data = data[skip:min(int64(len(data)), off+n-start)]
		if out == nil && int64(len(data)) == n {
			return data, nil
		}
		out = append(out, data...)
		pos += int64(len(data))
	}
	return out, nil
}

// DropBlobs implements domain.BlobStore.
func (s *Store) DropBlobs(ctx context.Context, ids ...string) error {
	for _, id := range ids {
		for id != "" {
			// from the end, so that what is left stays without gaps
			res, err := s.db.ExecContext(ctx, `DELETE FROM blob_chunks WHERE blob_id = ?
				AND start_offset > (SELECT MAX(start_offset) FROM blob_chunks WHERE blob_id = ?) - ?
				AND NOT EXISTS (SELECT 1 FROM blob_files WHERE blob_files.blob_id = blob_chunks.blob_id)`, id, id, int64(dropSpan))
			if err != nil {
				return fmt.Errorf("drop content: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil {
				return fmt.Errorf("drop content: %w", err)
			} else if n == 0 {
				break
			}
		}
	}
	return nil
}

// DropUnnamedBlobs implements domain.BlobStore.
func (s *Store) DropUnnamedBlobs(ctx context.Context) error {
	ids, err := s.texts(ctx, `SELECT blob_id FROM blob_chunks WHERE start_offset = 0
		AND NOT EXISTS (SELECT 1 FROM blob_files WHERE blob_files.blob_id = blob_chunks.blob_id)`)
	if err != nil {
		return fmt.Errorf("unnamed content: %w", err)
	}
	return s.DropBlobs(ctx, ids...)
}

// texts runs a query of one text column.
func (s *Store) texts(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// putBlobFile writes one entry, after a look at whether its content is all there.
func putBlobFile(ctx context.Context, c Querier, space, owner string, f domain.BlobFile) error {
	if f.Blob.ID != "" {
		var size int64
		if err := c.QueryRowContext(ctx, "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM blob_chunks WHERE blob_id = ?", f.Blob.ID).Scan(&size); err != nil {
			return err
		}
		if size != f.Blob.Size {
			return fmt.Errorf("%s has %d bytes stored, not %d", f.Path, size, f.Blob.Size)
		}
	}
	_, err := c.ExecContext(ctx, `INSERT INTO blob_files (space, owner, path, kind, mode, blob_id, size, sha256, modified_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (space, owner, path) DO UPDATE SET kind = excluded.kind, mode = excluded.mode,
		blob_id = excluded.blob_id, size = excluded.size, sha256 = excluded.sha256, modified_ms = excluded.modified_ms`,
		space, owner, f.Path, f.Kind, int64(f.Mode), f.Blob.ID, f.Blob.Size, f.Blob.SHA256, f.Modified.UnixMilli())
	return err
}

// changeBlobFiles runs fn in one transaction and then drops the contents it returns. That they
// are dropped is not part of the change: what stays is dropped at the next start.
func (s *Store) changeBlobFiles(ctx context.Context, fn func(c Querier) (drop []string, err error)) error {
	var drop []string
	if err := s.db.serialized(ctx, func(c Querier) (err error) {
		drop, err = fn(c)
		return err
	}); err != nil {
		return err
	}
	_ = s.DropBlobs(context.WithoutCancel(ctx), drop...)
	return nil
}

// ReplaceBlobFiles implements domain.BlobStore.
func (s *Store) ReplaceBlobFiles(ctx context.Context, space, owner string, files []domain.BlobFile) error {
	err := s.changeBlobFiles(ctx, func(c Querier) ([]string, error) {
		old, err := blobFiles(ctx, c, space, owner)
		if err != nil {
			return nil, err
		}
		if _, err := c.ExecContext(ctx, "DELETE FROM blob_files WHERE space = ? AND owner = ?", space, owner); err != nil {
			return nil, err
		}
		for _, f := range files {
			if err := putBlobFile(ctx, c, space, owner, f); err != nil {
				return nil, err
			}
		}
		return blobIDs(old), nil
	})
	if err != nil {
		return fmt.Errorf("replace the files of %s %s: %w", space, owner, err)
	}
	return nil
}

// PutBlobFile implements domain.BlobStore.
func (s *Store) PutBlobFile(ctx context.Context, space, owner string, file domain.BlobFile) error {
	err := s.changeBlobFiles(ctx, func(c Querier) ([]string, error) {
		old, err := blobFiles(ctx, c, space, owner)
		if err != nil {
			return nil, err
		}
		if len(old) == 0 && file.Path != "." {
			if err := putBlobFile(ctx, c, space, owner, domain.BlobFile{Path: ".", Kind: domain.OutputDir, Mode: 0o755, Modified: file.Modified}); err != nil {
				return nil, err
			}
		}
		var drop []string
		for _, f := range old {
			if f.Path == file.Path {
				drop = blobIDs([]domain.BlobFile{f})
			}
		}
		return drop, putBlobFile(ctx, c, space, owner, file)
	})
	if err != nil {
		return fmt.Errorf("store %s of %s %s: %w", file.Path, space, owner, err)
	}
	return nil
}

// AddBlobFiles implements domain.BlobStore.
func (s *Store) AddBlobFiles(ctx context.Context, space, owner string, files []domain.BlobFile) error {
	err := s.changeBlobFiles(ctx, func(c Querier) ([]string, error) {
		list, err := blobFiles(ctx, c, space, owner)
		if err != nil {
			return nil, err
		}
		old := make(map[string]domain.BlobFile, len(list))
		for _, f := range list {
			old[f.Path] = f
		}
		var drop []string
		for _, f := range files {
			was, ok := old[f.Path]
			switch {
			case !ok:
				if err := putBlobFile(ctx, c, space, owner, f); err != nil {
					return nil, err
				}
			case was.Kind != f.Kind || was.Blob.SHA256 != f.Blob.SHA256:
				return nil, fmt.Errorf("%s: %w", f.Path, domain.ErrBlobConflict)
			case was.Blob.ID != f.Blob.ID:
				drop = append(drop, f.Blob.ID)
			}
		}
		return drop, nil
	})
	if err != nil {
		return fmt.Errorf("add files to %s %s: %w", space, owner, err)
	}
	return nil
}

func blobIDs(files []domain.BlobFile) []string {
	var ids []string
	for _, f := range files {
		if f.Blob.ID != "" {
			ids = append(ids, f.Blob.ID)
		}
	}
	return ids
}

func blobFiles(ctx context.Context, c Querier, space, owner string) ([]domain.BlobFile, error) {
	rows, err := c.QueryContext(ctx, `SELECT path, kind, mode, blob_id, size, sha256, modified_ms FROM blob_files
		WHERE space = ? AND owner = ? ORDER BY path`, space, owner)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.BlobFile
	for rows.Next() {
		var f domain.BlobFile
		var modified int64
		if err := rows.Scan(&f.Path, &f.Kind, &f.Mode, &f.Blob.ID, &f.Blob.Size, &f.Blob.SHA256, &modified); err != nil {
			return nil, err
		}
		f.Modified = time.UnixMilli(modified).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}

// BlobFiles implements domain.BlobStore.
func (s *Store) BlobFiles(ctx context.Context, space, owner string) ([]domain.BlobFile, error) {
	files, err := blobFiles(ctx, s.db, space, owner)
	if err == nil && len(files) == 0 {
		err = domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("files of %s %s: %w", space, owner, err)
	}
	return files, nil
}

// BlobOwners implements domain.BlobStore.
func (s *Store) BlobOwners(ctx context.Context, space string) ([]string, error) {
	out, err := s.texts(ctx, "SELECT DISTINCT owner FROM blob_files WHERE space = ? ORDER BY owner", space)
	if err != nil {
		return nil, fmt.Errorf("owners of %s files: %w", space, err)
	}
	return out, nil
}

// RemoveBlobFiles implements domain.BlobStore.
func (s *Store) RemoveBlobFiles(ctx context.Context, space, owner, dir string) (bool, error) {
	found := false
	err := s.changeBlobFiles(ctx, func(c Querier) ([]string, error) {
		files, err := blobFiles(ctx, c, space, owner)
		if err != nil {
			return nil, err
		}
		var gone []domain.BlobFile
		for _, f := range files {
			if domain.InDir(f.Path, dir) {
				gone = append(gone, f)
				if _, err := c.ExecContext(ctx, "DELETE FROM blob_files WHERE space = ? AND owner = ? AND path = ?", space, owner, f.Path); err != nil {
					return nil, err
				}
			}
		}
		found = len(gone) > 0
		return blobIDs(gone), nil
	})
	if err != nil {
		return false, fmt.Errorf("remove %s of %s %s: %w", dir, space, owner, err)
	}
	return found, nil
}
