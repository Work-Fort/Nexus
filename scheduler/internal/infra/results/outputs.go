package results

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// maxDecompressScan bounds how much a decompressed read looks at (a tail has to run through
// the stream).
const maxDecompressScan = 256 << 20

// afterCheck is a test hook: it runs after a path was looked at and before it is opened.
var afterCheck func()

// Outputs implements domain.OutputStore over <Root>/<job id>/. It opens the job directory
// as a root (os.Root: no path component can lead out of it, however a link is swapped
// meanwhile), refuses every symbolic link on the path, opens with O_NOFOLLOW and O_NONBLOCK,
// checks the opened descriptor is a regular file, and checks where the descriptor really
// points.
type Outputs struct{ Root string }

var _ domain.OutputStore = Outputs{}

// CleanRel returns the clean relative form of a path in a job's results, or ErrOutputPath.
func CleanRel(rel string) (string, error) { return cleanRel(rel) }

// cleanRel returns the clean relative form of rel, or ErrOutputPath.
func cleanRel(rel string) (string, error) {
	if len(rel) > 1024 || strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') || strings.HasPrefix(rel, "/") {
		return "", domain.ErrOutputPath
	}
	for _, el := range strings.Split(rel, "/") {
		if el == ".." {
			return "", domain.ErrOutputPath
		}
	}
	c := path.Clean(rel)
	if c == ".." || strings.HasPrefix(c, "../") || path.IsAbs(c) {
		return "", domain.ErrOutputPath
	}
	return c, nil
}

// job opens the job's directory as a root. realDir is its real path.
func (o Outputs) job(jobID string) (root *os.Root, realDir string, err error) {
	if !domain.ValidID(jobID) || o.Root == "" {
		return nil, "", domain.ErrOutputPath
	}
	dir := filepath.Join(o.Root, jobID)
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", domain.ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	if !st.IsDir() { // a link or a file in place of the directory
		return nil, "", domain.ErrOutputPath
	}
	if realDir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, "", err
	}
	if root, err = os.OpenRoot(dir); err != nil {
		return nil, "", err
	}
	return root, realDir, nil
}

// noLinks looks at every component of rel and refuses a symbolic link.
func noLinks(root *os.Root, rel string) error {
	if rel == "." {
		return nil
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		st, err := root.Lstat(strings.Join(parts[:i+1], "/"))
		if errors.Is(err, fs.ErrNotExist) {
			return domain.ErrNotFound
		}
		if err != nil {
			return domain.ErrOutputPath
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return domain.ErrOutputPath
		}
		if i < len(parts)-1 && !st.IsDir() {
			return domain.ErrOutputPath
		}
	}
	return nil
}

// open opens rel safely. wantDir says whether a directory or a regular file is wanted.
func (o Outputs) open(jobID, rel string, wantDir bool) (*os.File, fs.FileInfo, func(), error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return nil, nil, nil, err
	}
	root, realDir, err := o.job(jobID)
	if err != nil {
		return nil, nil, nil, err
	}
	closeAll := func() { _ = root.Close() }
	if err := noLinks(root, rel); err != nil {
		closeAll()
		return nil, nil, nil, err
	}
	if afterCheck != nil {
		afterCheck()
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		closeAll()
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, domain.ErrNotFound
		}
		return nil, nil, nil, domain.ErrOutputPath
	}
	closeAll2 := func() { _ = f.Close(); _ = root.Close() }
	st, err := f.Stat()
	if err != nil || (wantDir && !st.IsDir()) || (!wantDir && !st.Mode().IsRegular()) {
		closeAll2()
		return nil, nil, nil, domain.ErrOutputPath
	}
	// the descriptor's real place must be inside the job's directory (where /proc says)
	if real, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd())); err == nil {
		real = strings.TrimSuffix(real, " (deleted)")
		if real != realDir && !strings.HasPrefix(real, realDir+string(filepath.Separator)) {
			closeAll2()
			return nil, nil, nil, domain.ErrOutputPath
		}
	}
	// Fd() puts a file in blocking mode; that is fine for a regular file or a directory
	return f, st, closeAll2, nil
}

// OpenFile opens a regular file of a job's results directory (for the artifact download),
// with the same confinement as Read: rel may not leave the directory or pass a link.
func (o Outputs) OpenFile(_ context.Context, jobID, rel string) (io.ReadCloser, int64, error) {
	f, st, closeAll, err := o.open(jobID, rel, false)
	if err != nil {
		return nil, 0, err
	}
	return closer{File: f, done: closeAll}, st.Size(), nil
}

// RemoveDir removes rel, a directory of a job's results directory, with what is in it. rel
// must be a plain relative path without links.
func (o Outputs) RemoveDir(_ context.Context, jobID, rel string) error {
	rel, err := cleanRel(rel)
	if err != nil || rel == "" || rel == "." {
		return domain.ErrOutputPath
	}
	root, _, err := o.job(jobID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := noLinks(root, rel); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	return root.RemoveAll(rel)
}

type closer struct {
	*os.File
	done func()
}

func (c closer) Close() error { c.done(); return nil }

// Stat says what rel is. A symbolic link on the path, the last component included, is refused.
func (o Outputs) Stat(_ context.Context, jobID, rel string) (domain.OutputEntry, error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return domain.OutputEntry{}, err
	}
	root, _, err := o.job(jobID)
	if err != nil {
		return domain.OutputEntry{}, err
	}
	defer func() { _ = root.Close() }()
	if err := noLinks(root, rel); err != nil {
		return domain.OutputEntry{}, err
	}
	st, err := root.Lstat(rel)
	if err != nil {
		return domain.OutputEntry{}, domain.ErrNotFound
	}
	e := domain.OutputEntry{Name: path.Base(rel), Kind: domain.OutputOther, Modified: st.ModTime().UTC()}
	switch {
	case st.IsDir():
		e.Kind = domain.OutputDir
	case st.Mode().IsRegular():
		e.Kind, e.Size = domain.OutputFile, st.Size()
	}
	return e, nil
}

// List lists a directory of the job's results.
func (o Outputs) List(_ context.Context, jobID, rel string, limit int) ([]domain.OutputEntry, bool, error) {
	f, _, done, err := o.open(jobID, rel, true)
	if err != nil {
		return nil, false, err
	}
	defer done()
	des, err := f.ReadDir(-1)
	if err != nil {
		return nil, false, err
	}
	sort.Slice(des, func(i, j int) bool { return des[i].Name() < des[j].Name() })
	var out []domain.OutputEntry
	truncated := false
	for _, de := range des {
		if limit > 0 && len(out) >= limit {
			truncated = true
			break
		}
		e := domain.OutputEntry{Name: de.Name(), Kind: domain.OutputOther}
		info, ierr := de.Info()
		if ierr == nil {
			e.Modified = info.ModTime().UTC()
		}
		switch t := de.Type(); {
		case t&fs.ModeSymlink != 0:
			e.Kind = domain.OutputLink
		case t.IsDir():
			e.Kind = domain.OutputDir
		case t.IsRegular():
			e.Kind = domain.OutputFile
			if ierr == nil {
				e.Size = info.Size()
			}
		}
		out = append(out, e)
	}
	return out, truncated, nil
}

// Read reads part of a file of the job's results.
func (o Outputs) Read(ctx context.Context, jobID, rel string, q domain.OutputQuery) (domain.OutputRead, error) {
	if err := CheckQuery(rel, q); err != nil {
		return domain.OutputRead{}, err
	}
	f, st, done, err := o.open(jobID, rel, false)
	if err != nil {
		return domain.OutputRead{}, err
	}
	defer done()
	var res domain.OutputRead
	if q.Decompress {
		res, err = readZstd(ctx, f, q)
	} else {
		return ReadPlain(st.Size(), q, func(off, n int64) ([]byte, error) {
			buf := make([]byte, n)
			if _, err := f.ReadAt(buf, off); err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			return buf, nil
		})
	}
	return checkText(res, err, q)
}

// CheckQuery refuses a query that no store answers.
func CheckQuery(rel string, q domain.OutputQuery) error {
	if q.MaxBytes <= 0 || q.Offset < 0 || q.TailLines < 0 {
		return domain.ErrOutputQuery
	}
	if q.Decompress && !strings.HasSuffix(rel, ".zst") {
		return fmt.Errorf("%w: decompress needs a .zst file", domain.ErrOutputQuery)
	}
	return nil
}

// checkText refuses binary data unless the query asks for it.
func checkText(res domain.OutputRead, err error, q domain.OutputQuery) (domain.OutputRead, error) {
	if err != nil {
		return domain.OutputRead{}, err
	}
	if !q.Raw && binary(res.Data) {
		return domain.OutputRead{}, domain.ErrOutputBinary
	}
	return res, nil
}

// ReadPlain answers a query about a file of size bytes that readAt reads: n bytes from off on.
func ReadPlain(size int64, q domain.OutputQuery, readAt func(off, n int64) ([]byte, error)) (domain.OutputRead, error) {
	res, err := readPlain(size, q, readAt)
	return checkText(res, err, q)
}

func readPlain(size int64, q domain.OutputQuery, readAt func(off, n int64) ([]byte, error)) (domain.OutputRead, error) {
	if q.TailLines > 0 {
		start := max(0, size-q.MaxBytes)
		var buf []byte
		if size > start {
			var err error
			if buf, err = readAt(start, size-start); err != nil {
				return domain.OutputRead{}, err
			}
		}
		idx, whole := lastLines(buf, q.TailLines)
		return domain.OutputRead{Data: buf[idx:], Size: size, Offset: start + int64(idx), Next: size, Truncated: start > 0 && !whole}, nil
	}
	off := min(q.Offset, size)
	n := min(q.MaxBytes, size-off)
	buf := []byte{}
	if n > 0 {
		var err error
		if buf, err = readAt(off, n); err != nil {
			return domain.OutputRead{}, err
		}
	}
	return domain.OutputRead{Data: buf, Size: size, Offset: off, Next: off + n, Truncated: off+n < size}, nil
}

// lastLines returns where the last n lines of b start. whole is false when b ran out
// before n lines were found (so the first line may be a partial one).
func lastLines(b []byte, n int) (idx int, whole bool) {
	end := len(b)
	if end > 0 && b[end-1] == '\n' {
		end--
	}
	idx = end
	for ; n > 0; n-- {
		i := bytes.LastIndexByte(b[:idx], '\n')
		if i < 0 {
			return 0, false
		}
		idx = i
		if n == 1 {
			return idx + 1, true
		}
	}
	return len(b), true
}

func readZstd(ctx context.Context, f *os.File, q domain.OutputQuery) (domain.OutputRead, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "zstd", "-dc", "-q", "--no-progress")
	cmd.Stdin = f
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return domain.OutputRead{}, err
	}
	if err := cmd.Start(); err != nil {
		return domain.OutputRead{}, fmt.Errorf("%w: zstd is not available on this host", domain.ErrOutputQuery)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	return readWindow(pipe, q), nil
}

// ReadUnpacked answers a query about the unpacked content that r gives, reading at most
// maxDecompressScan of it.
func ReadUnpacked(r io.Reader, q domain.OutputQuery) (domain.OutputRead, error) {
	return checkText(readWindow(r, q), nil, q)
}

func readWindow(pipe io.Reader, q domain.OutputQuery) domain.OutputRead {
	var window []byte // the bytes kept: the first MaxBytes after Offset, or the last MaxBytes
	var pos, base int64
	truncated := false
	buf := make([]byte, 64<<10)
	for {
		n, rerr := pipe.Read(buf)
		chunk := buf[:n]
		if q.TailLines > 0 {
			window = append(window, chunk...)
			if int64(len(window)) > q.MaxBytes {
				cut := int64(len(window)) - q.MaxBytes
				window = append(window[:0], window[cut:]...)
				base += cut
			}
		} else {
			if pos+int64(len(chunk)) > q.Offset {
				skip := max(0, q.Offset-pos)
				room := q.MaxBytes - int64(len(window))
				take := chunk[skip:]
				if int64(len(take)) > room {
					take = take[:room]
					truncated = true
				}
				window = append(window, take...)
			}
			if truncated {
				break
			}
		}
		pos += int64(n)
		if pos >= maxDecompressScan {
			truncated = true
			break
		}
		if rerr != nil {
			break
		}
	}
	if q.TailLines > 0 {
		idx, whole := lastLines(window, q.TailLines)
		return domain.OutputRead{Data: window[idx:], Offset: base + int64(idx), Next: pos, Truncated: truncated || (base > 0 && !whole)}
	}
	return domain.OutputRead{Data: window, Offset: q.Offset, Next: q.Offset + int64(len(window)), Truncated: truncated}
}

// binary reports whether the start of data is not text: a NUL byte or bytes that are not
// UTF-8 (a character cut at either end of the sample is let through).
func binary(data []byte) bool {
	s := data[:min(len(data), 8192)]
	if bytes.IndexByte(s, 0) >= 0 {
		return true
	}
	for lead := 0; lead <= 3 && lead <= len(s); lead++ {
		if lead > 0 && !(s[lead-1]&0xC0 == 0x80) {
			break
		}
		for tail := 0; tail <= 3 && lead+tail <= len(s); tail++ {
			if utf8.Valid(s[lead : len(s)-tail]) {
				return false
			}
		}
	}
	return true
}
