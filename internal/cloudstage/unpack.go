// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Errors returned by Unpack. Callers test with errors.Is.
var (
	ErrUnsafePath  = errors.New("archive entry has an unsafe path")
	ErrUnsafeType  = errors.New("archive entry is not a regular file or directory")
	ErrTooLarge    = errors.New("archive exceeds its byte cap")
	ErrBadArchive  = errors.New("archive is malformed or truncated")
	errLimitNotSet = errors.New("unpack needs a positive MaxTotalBytes")
)

// UnpackLimits caps an unpack. Bytes are counted while streaming, so a lying
// header cannot get more through than the cap.
type UnpackLimits struct {
	MaxTotalBytes int64 // required: total bytes of file content
	MaxFileBytes  int64 // 0 means MaxTotalBytes
	MaxEntries    int   // 0 means 1,000,000
}

// UnpackTarZst unpacks a zstd-compressed tar from r into dir, which must
// exist. It is the one hardened unpack shared by the stager and the node.
func UnpackTarZst(r io.Reader, dir string, lim UnpackLimits) (int64, error) {
	zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	defer zr.Close()
	return UnpackTar(zr, dir, lim)
}

// UnpackTar unpacks an uncompressed tar from r into dir. It refuses absolute
// paths, any ".." element, links, devices, FIFOs and anything past the caps,
// and it writes only through an os.Root opened on dir.
func UnpackTar(r io.Reader, dir string, lim UnpackLimits) (int64, error) {
	if lim.MaxTotalBytes <= 0 {
		return 0, errLimitNotSet
	}
	if lim.MaxFileBytes <= 0 || lim.MaxFileBytes > lim.MaxTotalBytes {
		lim.MaxFileBytes = lim.MaxTotalBytes
	}
	if lim.MaxEntries <= 0 {
		lim.MaxEntries = 1_000_000
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	tr := tar.NewReader(r)
	var total int64
	for entries := 0; ; entries++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return total, nil
		}
		if err != nil {
			return total, fmt.Errorf("%w: %v", ErrBadArchive, err)
		}
		if entries >= lim.MaxEntries {
			return total, fmt.Errorf("%w: more than %d entries", ErrTooLarge, lim.MaxEntries)
		}
		name, err := safeName(hdr.Name)
		if err != nil {
			return total, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if name == "." {
				continue
			}
			if err := root.MkdirAll(name, 0o755); err != nil {
				return total, err
			}
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // TypeRegA is still written by old tools
			if hdr.Size > lim.MaxFileBytes || hdr.Size > lim.MaxTotalBytes-total {
				return total, fmt.Errorf("%w: %s", ErrTooLarge, name)
			}
			if d := path.Dir(name); d != "." {
				if err := root.MkdirAll(d, 0o755); err != nil {
					return total, err
				}
			}
			mode := fs.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return total, err
			}
			remaining := min(lim.MaxFileBytes, lim.MaxTotalBytes-total)
			n, err := io.Copy(f, io.LimitReader(tr, remaining+1))
			cerr := f.Close()
			total += n
			if err != nil {
				return total, fmt.Errorf("%w: %s: %v", ErrBadArchive, name, err)
			}
			if n > remaining {
				return total, fmt.Errorf("%w: %s", ErrTooLarge, name)
			}
			if n != hdr.Size {
				return total, fmt.Errorf("%w: %s: short file", ErrBadArchive, name)
			}
			if cerr != nil {
				return total, cerr
			}
		case tar.TypeXGlobalHeader:
			continue
		default:
			return total, fmt.Errorf("%w: %s (type %q)", ErrUnsafeType, hdr.Name, hdr.Typeflag)
		}
	}
}

// safeName cleans an entry name and refuses absolute paths and "..".
func safeName(name string) (string, error) {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}
	for _, part := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		if part == ".." {
			return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
		}
	}
	return path.Clean(name), nil
}
