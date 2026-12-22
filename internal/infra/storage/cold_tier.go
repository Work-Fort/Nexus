// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Cold stream file suffixes. A drive has at most one stream: compressed or
// not, as written by the store that put it.
const (
	coldSuffixRaw  = ".btrfs"
	coldSuffixZstd = ".btrfs.zst"
	coldSuffixSum  = ".sha256"
)

// validColdID matches the drive IDs a cold store accepts: one path element of
// safe characters, so an ID can never name a file outside the directory.
var validColdID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// POSIXColdDriveStore keeps drive send streams as plain files in one
// directory. It uses only portable file operations (create, write, fsync,
// rename, remove), so the directory may be local or on NFSv4.2; it never
// issues btrfs ioctls. Paths depend only on the drive ID, so any node that
// mounts the directory finds the same stream.
//
// Each stream is <dir>/<id>.btrfs (or <id>.btrfs.zst when compressed) with a
// <dir>/<id>.sha256 sidecar holding the digest of the uncompressed stream.
// The sidecar is written before the stream is renamed into place, so a
// stream file never exists without its digest.
type POSIXColdDriveStore struct {
	dir      string
	compress bool
}

var _ domain.ColdDriveStore = (*POSIXColdDriveStore)(nil)

// ColdStoreMarker is the file that marks a directory as a cold drive store.
// InitPOSIXColdDriveStore writes it; the store refuses to write streams, and
// tiering refuses to run, while it is missing, so an unmounted network
// directory never silently receives drives on the local disk underneath.
const ColdStoreMarker = ".nexus-cold-store"

// ErrColdStoreNotReady is returned while the store's directory or its marker
// is missing (for example a network filesystem that isn't mounted).
var ErrColdStoreNotReady = errors.New("cold drive store not ready")

// NewPOSIXColdDriveStore returns a cold store in dir. It does not create
// dir: the directory must exist and carry the marker that
// InitPOSIXColdDriveStore writes before the store is used (see Ready). With
// compress, new streams are written zstd-compressed; streams of either kind
// are read back.
func NewPOSIXColdDriveStore(dir string, compress bool) (*POSIXColdDriveStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("cold drive store: empty directory: %w", domain.ErrValidation)
	}
	return &POSIXColdDriveStore{dir: dir, compress: compress}, nil
}

// InitPOSIXColdDriveStore marks the existing directory dir as a cold drive
// store by writing its marker file, if it isn't marked already. Run it once
// on the mounted directory; it never creates dir.
func InitPOSIXColdDriveStore(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("cold drive store: empty directory: %w", domain.ErrValidation)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("cold drive store: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("cold drive store: %s is not a directory: %w", dir, domain.ErrValidation)
	}
	marker := filepath.Join(dir, ColdStoreMarker)
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("cold drive store: marker id: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ColdStoreMarker+".tmp-*")
	if err != nil {
		return fmt.Errorf("cold drive store: write marker: %w", err)
	}
	_, err = fmt.Fprintf(tmp, "nexus cold drive store %s\n", hex.EncodeToString(id[:]))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), marker)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("cold drive store: write marker: %w", err)
	}
	syncDir(dir)
	return nil
}

// Ready reports whether the store's directory exists and carries its
// marker. It fails with ErrColdStoreNotReady otherwise.
func (s *POSIXColdDriveStore) Ready(context.Context) error {
	fi, err := os.Stat(filepath.Join(s.dir, ColdStoreMarker))
	if err != nil {
		return fmt.Errorf("cold drive store %s: marker %s missing (not mounted, or not set up with `nexus drive cold-init`): %w: %w",
			s.dir, ColdStoreMarker, ErrColdStoreNotReady, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("cold drive store %s: marker %s is not a file: %w", s.dir, ColdStoreMarker, ErrColdStoreNotReady)
	}
	return nil
}

// RemoveTemp removes temporary files an interrupted PutStream left for the
// drive. Call it only while no PutStream for the drive can be running.
func (s *POSIXColdDriveStore) RemoveTemp(_ context.Context, driveID string) error {
	if err := checkColdID(driveID); err != nil {
		return err
	}
	var errs []error
	for _, pat := range []string{"." + driveID + ".tmp-*", "." + driveID + ".sum-*"} {
		matches, err := filepath.Glob(filepath.Join(s.dir, pat))
		if err != nil {
			return fmt.Errorf("cold drive store: %w", err)
		}
		for _, m := range matches {
			if err := os.Remove(m); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("cold drive store: remove temp files of %s: %w", driveID, err)
	}
	return nil
}

// Dir returns the store's directory.
func (s *POSIXColdDriveStore) Dir() string { return s.dir }

func checkColdID(id string) error {
	if !validColdID.MatchString(id) || filepath.Base(id) != id || strings.Contains(id, "..") {
		return fmt.Errorf("cold drive store: invalid drive id %q: %w", id, domain.ErrValidation)
	}
	return nil
}

func (s *POSIXColdDriveStore) path(id, suffix string) string {
	return filepath.Join(s.dir, id+suffix)
}

// PutStream writes src to a temporary file in the store's directory while
// hashing it, syncs it, writes the digest sidecar, and renames the stream into
// place. On any error the temporary files are removed and an earlier stream
// for the drive, if any, is left as it was.
func (s *POSIXColdDriveStore) PutStream(ctx context.Context, driveID string, src io.Reader) (size int64, sum string, err error) {
	if err := checkColdID(driveID); err != nil {
		return 0, "", err
	}
	// Never write into a directory that isn't the store (an unmounted
	// mount point, say).
	if err := s.Ready(ctx); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(s.dir, "."+driveID+".tmp-*")
	if err != nil {
		return 0, "", fmt.Errorf("cold drive store: create temp: %w", err)
	}
	tmpName := tmp.Name()
	var sumTmpName string
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			if sumTmpName != "" {
				_ = os.Remove(sumTmpName)
			}
		}
	}()

	h := sha256.New()
	buf := bufio.NewWriterSize(tmp, 1<<20)
	var sink io.Writer = buf
	var enc *zstd.Encoder
	if s.compress {
		enc, err = zstd.NewWriter(buf, zstd.WithEncoderConcurrency(1))
		if err != nil {
			return 0, "", fmt.Errorf("cold drive store: zstd: %w", err)
		}
		sink = enc
	}
	size, err = io.Copy(io.MultiWriter(sink, h), ctxReader{ctx: ctx, r: src})
	if err != nil {
		if enc != nil {
			_ = enc.Close()
		}
		return 0, "", fmt.Errorf("cold drive store: write stream: %w", err)
	}
	if enc != nil {
		if err = enc.Close(); err != nil {
			return 0, "", fmt.Errorf("cold drive store: finish zstd: %w", err)
		}
	}
	if err = buf.Flush(); err != nil {
		return 0, "", fmt.Errorf("cold drive store: flush: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return 0, "", fmt.Errorf("cold drive store: sync: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return 0, "", fmt.Errorf("cold drive store: close: %w", err)
	}
	sum = hex.EncodeToString(h.Sum(nil))

	// The sidecar first: a stream file is only ever visible with its digest.
	sumTmp, err := os.CreateTemp(s.dir, "."+driveID+".sum-*")
	if err != nil {
		return 0, "", fmt.Errorf("cold drive store: create sidecar: %w", err)
	}
	sumTmpName = sumTmp.Name()
	if _, err = sumTmp.WriteString(sum + "\n"); err == nil {
		err = sumTmp.Sync()
	}
	if cerr := sumTmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, "", fmt.Errorf("cold drive store: write sidecar: %w", err)
	}
	if err = os.Rename(sumTmpName, s.path(driveID, coldSuffixSum)); err != nil {
		return 0, "", fmt.Errorf("cold drive store: install sidecar: %w", err)
	}
	sumTmpName = ""

	final, stale := s.path(driveID, coldSuffixRaw), s.path(driveID, coldSuffixZstd)
	if s.compress {
		final, stale = stale, final
	}
	if err = os.Rename(tmpName, final); err != nil {
		return 0, "", fmt.Errorf("cold drive store: install stream: %w", err)
	}
	// A stream of the other kind is now outdated. Failing to remove it is an
	// error: a leftover compressed stream would be read instead of this one.
	if err = os.Remove(stale); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, "", fmt.Errorf("cold drive store: remove outdated stream: %w", err)
	}
	syncDir(s.dir)
	return size, sum, nil
}

// syncDir flushes a directory's entries so renames survive a crash. Some
// filesystems refuse fsync on directories; that is not an error here.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// streamFile returns the path of the drive's stream and whether it is
// compressed, or fs.ErrNotExist.
func (s *POSIXColdDriveStore) streamFile(id string) (string, bool, error) {
	for _, c := range []struct {
		suffix string
		zst    bool
	}{{coldSuffixZstd, true}, {coldSuffixRaw, false}} {
		p := s.path(id, c.suffix)
		if _, err := os.Stat(p); err == nil {
			return p, c.zst, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", false, fmt.Errorf("cold drive store: stat %s: %w", p, err)
		}
	}
	return "", false, fs.ErrNotExist
}

func (s *POSIXColdDriveStore) readSum(id string) (string, error) {
	b, err := os.ReadFile(s.path(id, coldSuffixSum))
	if err != nil {
		return "", err
	}
	sum := strings.TrimSpace(string(b))
	if len(sum) != sha256.Size*2 {
		return "", fmt.Errorf("cold drive store: malformed digest for %s: %w", id, ErrColdChecksum)
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", fmt.Errorf("cold drive store: malformed digest for %s: %w: %w", id, ErrColdChecksum, err)
	}
	return sum, nil
}

// GetStream opens the drive's stream, decompressing it if needed. The
// returned reader checks the SHA-256 of everything it returned when it
// reaches the end and fails with an error instead of io.EOF on a mismatch.
func (s *POSIXColdDriveStore) GetStream(_ context.Context, driveID string) (io.ReadCloser, string, error) {
	if err := checkColdID(driveID); err != nil {
		return nil, "", err
	}
	p, zst, err := s.streamFile(driveID)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("cold stream for drive %s: %w", driveID, domain.ErrNotFound)
		}
		return nil, "", err
	}
	want, err := s.readSum(driveID)
	if err != nil {
		return nil, "", fmt.Errorf("cold drive store: digest for %s: %w", driveID, err)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, "", fmt.Errorf("cold drive store: open %s: %w", p, err)
	}
	vr := &verifyingReader{file: f, h: sha256.New(), want: want, id: driveID}
	vr.src = &errReader{r: f}
	vr.r = bufio.NewReaderSize(vr.src, 1<<20)
	if zst {
		dec, err := zstd.NewReader(vr.r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
		if err != nil {
			_ = f.Close()
			return nil, "", fmt.Errorf("cold drive store: zstd: %w", err)
		}
		vr.dec = dec
		vr.r = dec
	}
	return vr, want, nil
}

// DeleteStream removes the drive's stream files and sidecar.
func (s *POSIXColdDriveStore) DeleteStream(_ context.Context, driveID string) error {
	if err := checkColdID(driveID); err != nil {
		return err
	}
	var errs []error
	// Stream files first: a sidecar without a stream is harmless, the
	// reverse is not.
	for _, suf := range []string{coldSuffixZstd, coldSuffixRaw, coldSuffixSum} {
		if err := os.Remove(s.path(driveID, suf)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	syncDir(s.dir)
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("cold drive store: delete %s: %w", driveID, err)
	}
	return nil
}

// Exists reports whether the drive has a stream with its digest sidecar.
func (s *POSIXColdDriveStore) Exists(_ context.Context, driveID string) (bool, error) {
	if err := checkColdID(driveID); err != nil {
		return false, err
	}
	if _, _, err := s.streamFile(driveID); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if _, err := os.Stat(s.path(driveID, coldSuffixSum)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ErrColdChecksum is returned by a cold stream reader whose data doesn't
// match its recorded digest.
var ErrColdChecksum = errors.New("cold drive stream checksum mismatch")

type verifyingReader struct {
	file *os.File
	src  *errReader
	dec  *zstd.Decoder
	r    io.Reader
	h    hash.Hash
	want string
	id   string
	err  error // sticky result once EOF was checked
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	if v.err != nil {
		return 0, v.err
	}
	n, err := v.r.Read(p)
	if n > 0 {
		v.h.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		got := hex.EncodeToString(v.h.Sum(nil))
		if got != v.want {
			v.err = fmt.Errorf("drive %s: got sha256 %s, want %s: %w", v.id, got, v.want, ErrColdChecksum)
		} else {
			v.err = io.EOF
		}
		return n, v.err
	}
	// The decompressor failing while the file reads fine means the stored
	// data is damaged.
	if err != nil && v.dec != nil && v.src.err == nil {
		v.err = fmt.Errorf("drive %s: decompress: %w: %w", v.id, ErrColdChecksum, err)
		return n, v.err
	}
	return n, err
}

func (v *verifyingReader) Close() error {
	if v.dec != nil {
		v.dec.Close()
	}
	return v.file.Close()
}

// errReader records the first read error other than io.EOF.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// ctxReader stops reading once ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
