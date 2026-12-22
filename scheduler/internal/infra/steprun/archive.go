package steprun

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// ErrArchiveTooLarge reports an archive whose contents exceed the byte cap.
var ErrArchiveTooLarge = errors.New("archive exceeds its byte limit")

type countingWriter struct {
	w     io.Writer
	n     int64
	limit int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.limit > 0 && c.n+int64(len(p)) > c.limit {
		return 0, ErrArchiveTooLarge
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// PackDir writes dir's regular files and directories as a zstd tar to w,
// refusing more than maxBytes of output, and returns the archive's sha256.
// Symlinks and special files are skipped.
func PackDir(dir string, w io.Writer, maxBytes int64) (string, error) {
	h := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(w, h), limit: maxBytes}
	zw, err := zstd.NewWriter(cw)
	if err != nil {
		return "", err
	}
	tw := tar.NewWriter(zw)
	if dir != "" {
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil || rel == "." {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() && !info.IsDir() {
				return nil
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel)
			hdr.Uname, hdr.Gname, hdr.Uid, hdr.Gid = "", "", 0, 0
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			_, err = io.Copy(tw, f)
			return err
		})
	}
	if err != nil {
		zw.Close()
		return "", err
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// UnpackArchive unpacks a zstd tar from r into dir. It refuses absolute paths,
// "..", links, devices and any entry type but files and directories, and stops
// once more than maxBytes of file content has been written, counting while it
// streams.
func UnpackArchive(r io.Reader, dir string, maxBytes int64) error {
	// The archive is untrusted: bound what the decoder may allocate.
	zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(64<<20), zstd.WithDecoderMaxMemory(512<<20))
	if err != nil {
		return err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := hdr.Name
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
			return fmt.Errorf("archive entry %q: bad path", name)
		}
		clean := path.Clean(name)
		if clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
			return fmt.Errorf("archive entry %q: escapes the directory", name)
		}
		dst := filepath.Join(dir, filepath.FromSlash(clean))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			if err := refuseLinkedParents(dir, dst); err != nil {
				return err
			}
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, maxBytes-total+1))
			_ = f.Close()
			if err != nil {
				return err
			}
			total += n
			if total > maxBytes {
				return ErrArchiveTooLarge
			}
		default:
			return fmt.Errorf("archive entry %q: type %q refused", name, string(hdr.Typeflag))
		}
	}
}

// refuseLinkedParents fails if any directory between root and dst is a symlink.
func refuseLinkedParents(root, dst string) error {
	rel, err := filepath.Rel(root, filepath.Dir(dst))
	if err != nil {
		return err
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("archive path %q: link refused", cur)
		}
	}
	return nil
}
