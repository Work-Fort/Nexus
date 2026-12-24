// SPDX-License-Identifier: Apache-2.0
package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/vmlog"
)

// DefaultVMLogMaxBytes caps a VM's active log file. One rotated backup of
// the same size is kept beside it.
const DefaultVMLogMaxBytes int64 = 10 << 20

// DefaultStoppedTTLSec is how long a stopped VM with reaping enabled is kept
// before it is deleted, unless the VM or policy says otherwise.
const DefaultStoppedTTLSec = 600

// MaxVMLogTailBytes bounds how much of a VM's log one read returns, so a
// single giant line cannot exhaust the daemon's memory.
const MaxVMLogTailBytes int64 = 4 << 20

var vmLogIDRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$`)

// logMark is a log file's size and modification time.
type logMark struct {
	size    int64
	modTime time.Time
}

func (s *VMService) vmLogMaxBytes() int64 {
	if s.config.VMLogMaxBytes > 0 {
		return s.config.VMLogMaxBytes
	}
	return DefaultVMLogMaxBytes
}

// vmLogPath returns the active log file of VM id, or "" when log capture is
// disabled. The name comes only from a validated VM ID, so it cannot leave
// the log directory.
func (s *VMService) vmLogPath(id string) string {
	if s.config.VMLogDir == "" || !vmLogIDRe.MatchString(id) || id == "." || id == ".." {
		return ""
	}
	return filepath.Join(s.config.VMLogDir, id+".log")
}

// notCapturedSuffix names the file beside a VM's log that says why its output
// is not being captured. It is a file so that it outlives a daemon restart, as
// the detached VM does.
const notCapturedSuffix = ".not-captured"

// notCapturedBeforeUpgrade is the reason for a VM that has been started but has
// no log file: every start that captures output creates one.
const notCapturedBeforeUpgrade = "the VM was last started without log capture; restart it to capture its output"

// recordLogCapture remembers why VM id's output is not being captured since
// its last start, or with "" that it is.
func (s *VMService) recordLogCapture(id, notCaptured string) {
	p := s.vmLogPath(id)
	if p == "" {
		return
	}
	p += notCapturedSuffix
	var err error
	if notCaptured == "" {
		if err = os.Remove(p); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	} else {
		err = os.WriteFile(p, []byte(notCaptured), 0o600)
	}
	if err != nil {
		log.Warn("record vm log capture", "id", id, "err", err)
	}
}

// logNotCaptured returns why the output of vm's last start is not captured, or
// "" if it is or the VM never ran. p is the VM's log path.
func logNotCaptured(vm *domain.VM, p string) string {
	if b, err := os.ReadFile(p + notCapturedSuffix); err == nil {
		return string(b)
	}
	if _, err := os.Stat(p); vm.StartedAt != nil && errors.Is(err, fs.ErrNotExist) {
		return notCapturedBeforeUpgrade
	}
	return ""
}

// removeVMLogs deletes VM id's active and rotated log files.
func (s *VMService) removeVMLogs(id string) {
	p := s.vmLogPath(id)
	if p == "" {
		return
	}
	for _, f := range []string{p, p + ".1", p + logBaseSuffix, p + notCapturedSuffix, p + domain.LogMarkerSuffix} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Warn("remove vm log", "id", id, "path", f, "err", err)
		}
	}
	s.logMu.Lock()
	delete(s.logMarks, id)
	s.logMu.Unlock()
}

// logBaseSuffix names the file beside a VM's log that holds the log's base:
// the number of bytes rotation has removed from the active file so far. A log
// offset counts from the start of the VM's output, not from the start of the
// active file: byte i of the active file is at offset base+i, and the rotated
// backup ends at offset base. Offsets therefore stay valid across rotation.
const logBaseSuffix = ".base"

// readLogBase returns the base of the log at path. It is at least the size of
// the rotated backup, so that no offset is negative; a log rotated by a
// version that kept no base starts at its backup.
func readLogBase(path string) int64 {
	var base int64
	if b, err := os.ReadFile(path + logBaseSuffix); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && v > 0 {
			base = v
		}
	}
	if fi, err := os.Stat(path + ".1"); err == nil && fi.Size() > base {
		base = fi.Size()
	}
	return base
}

// writeLogBase records base as the base of the log at path.
func writeLogBase(path string, base int64) error {
	tmp := path + logBaseSuffix + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(base, 10)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path+logBaseSuffix); err != nil {
		os.Remove(tmp) //nolint:errcheck
		return err
	}
	return nil
}

// sweepVMLog counts new output in VM id's log as activity, then rotates the
// log if it outgrew its cap. Rotation copies the newest bytes to <id>.log.1
// and truncates the active file in place: the runtime's shim writes with
// O_APPEND, so its next write lands at offset 0 and leaves no hole. The size
// and time the file has after rotation are remembered, so the daemon's own
// truncation is never mistaken for output.
func (s *VMService) sweepVMLog(id string) {
	p := s.vmLogPath(id)
	if p == "" {
		return
	}
	fi, err := os.Stat(p)
	if err != nil {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logMarks == nil {
		s.logMarks = make(map[string]logMark)
	}
	cur := logMark{size: fi.Size(), modTime: fi.ModTime()}
	if prev, ok := s.logMarks[id]; !ok || prev.size != cur.size || !prev.modTime.Equal(cur.modTime) {
		// New output since we last looked (or the first look since the
		// daemon started): the file's mtime is when the VM last wrote.
		if cur.size > 0 {
			s.bumpActivity(id, cur.modTime.UTC())
		}
	}
	s.logMarks[id] = cur
	if cur.size <= s.vmLogMaxBytes() {
		return
	}
	if err := rotateLogFile(p, s.vmLogMaxBytes()); err != nil {
		log.Warn("rotate vm log", "id", id, "err", err)
		return
	}
	if fi, err := os.Stat(p); err == nil {
		s.logMarks[id] = logMark{size: fi.Size(), modTime: fi.ModTime()}
	}
}

// rotateLogFile copies the last keep bytes of path, from the first line that
// starts in them, to path.1, replacing it, adds the active file's size to the
// log's base and truncates path to zero length. The caller holds logMu.
func rotateLogFile(path string, keep int64) error {
	base := readLogBase(path)
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	start := size - keep
	if start < 0 {
		start = 0
	}
	if start > 0 {
		start = nextLineStart(src, start, size)
	}
	tmp := path + ".1.tmp"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, io.NewSectionReader(src, start, size-start)); err != nil {
		dst.Close()
		os.Remove(tmp) //nolint:errcheck
		return err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp) //nolint:errcheck
		return err
	}
	if err := os.Rename(tmp, path+".1"); err != nil {
		os.Remove(tmp) //nolint:errcheck
		return err
	}
	if err := writeLogBase(path, base+size); err != nil {
		return err
	}
	if err := os.Truncate(path, 0); err != nil {
		// The active file still holds its bytes: keep its old base.
		writeLogBase(path, base) //nolint:errcheck
		return err
	}
	return nil
}

// nextLineStart returns where the first line starting at or after at begins in
// f, whose size is size: just after the first line break at or after at-1. It
// returns at when no line starts before size, so a giant line is still kept in
// part.
func nextLineStart(f io.ReaderAt, at, size int64) int64 {
	buf := make([]byte, 64<<10)
	for pos := at - 1; pos < size; pos += int64(len(buf)) {
		n, err := f.ReadAt(buf, pos)
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			if next := pos + int64(i) + 1; next < size {
				return next
			}
			return at
		}
		if err != nil {
			break
		}
	}
	return at
}

// VMLogTail is the end of a VM's log.
type VMLogTail struct {
	VM *domain.VM
	// Lines are the last lines of the log, oldest first, without newlines.
	Lines []string
	// Records are the last records of the log, oldest first, from which Lines
	// come. Their offsets count across rotation (see logBaseSuffix), so
	// ReadVMLogFrom can resume from any of them.
	Records []vmlog.Record
	// Offset is the end of the log when it was read; follow from here.
	Offset int64
	// NotCaptured is why the output of the VM's last start is not captured, or
	// "" if it is. Lines can then only come from earlier starts.
	NotCaptured string
	// Empty is whether the log has no output at all, whatever Lines asked for.
	Empty bool
}

// TailVMLog returns up to n of the last lines of a VM's main-process output,
// reading the rotated backup too when needed. At most maxBytes (capped at
// MaxVMLogTailBytes) are read; a line longer than that is cut to its end.
func (s *VMService) TailVMLog(ctx context.Context, ref string, n int, maxBytes int64) (*VMLogTail, error) {
	vm, err := s.store.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.CheckLogs(ctx, vm); err != nil {
		return nil, err
	}
	p := s.vmLogPath(vm.ID)
	if p == "" {
		return nil, fmt.Errorf("vm log capture is not enabled: %w", domain.ErrUnavailable)
	}
	s.sweepVMLog(vm.ID)
	if maxBytes <= 0 || maxBytes > MaxVMLogTailBytes {
		maxBytes = MaxVMLogTailBytes
	}
	s.logMu.Lock()
	base := readLogBase(p)
	rotated, _, active, activeEnd, err := readLogTailParts(p, maxBytes)
	s.logMu.Unlock()
	if err != nil {
		return nil, err
	}
	// The backup ends at base; the active file starts there.
	recs := parseAll(rotated, base-int64(len(rotated)))
	recs = append(recs, parseAll(active, base+activeEnd-int64(len(active)))...)
	offset := base + activeEnd
	if n <= 0 {
		recs = nil
	} else if len(recs) > n {
		recs = recs[len(recs)-n:]
	}
	lines := vmlog.Plain(recs)
	if lines == nil {
		lines = []string{}
	}
	return &VMLogTail{VM: vm, Lines: lines, Records: recs, Offset: offset,
		NotCaptured: logNotCaptured(vm, p), Empty: len(rotated)+len(active) == 0}, nil
}

// parseAll parses data, read from offset base, including a last line without a
// line break.
func parseAll(data []byte, base int64) []vmlog.Record {
	recs, rest := vmlog.Parse(data, base)
	if rest > 0 {
		at := len(data) - rest
		recs = append(recs, vmlog.ParseLine(data[at:], base+int64(at)))
	}
	return recs
}

// readLogTailParts returns up to maxBytes from the end of path.1 and path
// together, and the size of each file read.
func readLogTailParts(path string, maxBytes int64) (rotated []byte, rotatedSize int64, active []byte, activeSize int64, err error) {
	active, activeSize, err = readFileTail(path, maxBytes)
	if err != nil || int64(len(active)) >= maxBytes {
		return nil, 0, active, activeSize, err
	}
	rotated, rotatedSize, err = readFileTail(path+".1", maxBytes-int64(len(active)))
	return rotated, rotatedSize, active, activeSize, err
}

// readFileTail reads up to max bytes from the end of path. A missing file is
// empty.
func readFileTail(path string, max int64) ([]byte, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := fi.Size()
	start := size - max
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	nr, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	buf = buf[:nr]
	if start > 0 {
		// Drop the partial first line, unless it is the only line.
		if i := bytes.IndexByte(buf, '\n'); i >= 0 && i < len(buf)-1 {
			buf = buf[i+1:]
		}
	}
	return buf, start + int64(nr), nil
}

// ReadVMLogFrom returns VM id's log from offset, up to max bytes, and the
// offset to continue from. Offsets count across rotation (see logBaseSuffix):
// an offset that rotation moved into the backup is read from there, then on
// into the active file, so a reader misses nothing. An offset older than the
// backup starts at the backup's oldest line; one past the end of the log (a
// log that shrank without rotation) starts at the beginning of the active
// file. A reader detects both from the returned data not starting at offset.
func (s *VMService) ReadVMLogFrom(id string, offset, max int64) ([]byte, int64, error) {
	p := s.vmLogPath(id)
	if p == "" {
		return nil, offset, fmt.Errorf("vm log capture is not enabled: %w", domain.ErrUnavailable)
	}
	// Read before sweeping, so a rotation this sweep makes loses nothing
	// that was already written; the next read goes on from the backup.
	defer s.sweepVMLog(id)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	base := readLogBase(p)
	activeSize, err := fileSize(p)
	if err != nil {
		return nil, offset, err
	}
	rotatedSize, err := fileSize(p + ".1")
	if err != nil {
		return nil, offset, err
	}
	end := base + activeSize
	if offset > end {
		offset = base
	}
	if offset < base-rotatedSize {
		offset = base - rotatedSize
	}
	if offset == end {
		return nil, offset, nil
	}
	n := end - offset
	if max > 0 && n > max {
		n = max
	}
	buf := make([]byte, 0, n)
	if offset < base {
		// The backup holds base-rotatedSize up to base.
		want := min(n, base-offset)
		b, err := readFileAt(p+".1", offset-(base-rotatedSize), want)
		if err != nil {
			return nil, offset, err
		}
		buf = append(buf, b...)
		if int64(len(b)) < want {
			return buf, offset + int64(len(buf)), nil
		}
	}
	if rest := n - int64(len(buf)); rest > 0 {
		b, err := readFileAt(p, offset+int64(len(buf))-base, rest)
		if err != nil {
			return nil, offset, err
		}
		buf = append(buf, b...)
	}
	return buf, offset + int64(len(buf)), nil
}

// fileSize returns the size of path; a missing file is empty.
func fileSize(path string) (int64, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// readFileAt reads up to n bytes of path from at. A missing file is empty.
func readFileAt(path string, at, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	nr, err := f.ReadAt(buf, at)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:nr], nil
}
