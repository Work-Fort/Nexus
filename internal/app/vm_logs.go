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
	for _, f := range []string{p, p + ".1", p + notCapturedSuffix, p + domain.LogMarkerSuffix} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Warn("remove vm log", "id", id, "path", f, "err", err)
		}
	}
	s.logMu.Lock()
	delete(s.logMarks, id)
	s.logMu.Unlock()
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

// rotateLogFile copies the last keep bytes of path to path.1, replacing it,
// and truncates path to zero length.
func rotateLogFile(path string, keep int64) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return err
	}
	start := fi.Size() - keep
	if start < 0 {
		start = 0
	}
	tmp := path + ".1.tmp"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, io.NewSectionReader(src, start, fi.Size()-start)); err != nil {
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
	return os.Truncate(path, 0)
}

// VMLogTail is the end of a VM's log.
type VMLogTail struct {
	VM *domain.VM
	// Lines are the last lines of the log, oldest first, without newlines.
	Lines []string
	// Records are the last records of the log, oldest first, from which Lines
	// come. Records from the rotated backup have offset 0, so resuming from
	// one sends the whole active file again.
	Records []vmlog.Record
	// Offset is the active log file's size when it was read; follow from here.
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
	rotated, active, offset, err := readLogTailParts(p, maxBytes)
	if err != nil {
		return nil, err
	}
	recs := parseAll(rotated, 0)
	for i := range recs {
		recs[i].Offset = 0
	}
	recs = append(recs, parseAll(active, offset-int64(len(active)))...)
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
// together, and the size of path.
func readLogTailParts(path string, maxBytes int64) (rotated, active []byte, activeSize int64, err error) {
	active, activeSize, err = readFileTail(path, maxBytes)
	if err != nil || int64(len(active)) >= maxBytes {
		return nil, active, activeSize, err
	}
	rotated, _, err = readFileTail(path+".1", maxBytes-int64(len(active)))
	return rotated, active, activeSize, err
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

// ReadVMLogFrom returns what was appended to VM id's active log since offset,
// up to max bytes, and the offset to continue from. When the log shrank
// (rotation), it restarts from the beginning of the active file; output
// written between the previous read and a rotation made by another sweep is
// only in the rotated backup and is not returned.
func (s *VMService) ReadVMLogFrom(id string, offset, max int64) ([]byte, int64, error) {
	p := s.vmLogPath(id)
	if p == "" {
		return nil, offset, fmt.Errorf("vm log capture is not enabled: %w", domain.ErrUnavailable)
	}
	// Read before sweeping, so a rotation this sweep makes loses nothing
	// that was already written; the next read starts over at offset 0.
	defer s.sweepVMLog(id)
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	size := fi.Size()
	if size < offset {
		offset = 0
	}
	if size == offset {
		return nil, offset, nil
	}
	n := size - offset
	if max > 0 && n > max {
		n = max
	}
	buf := make([]byte, n)
	nr, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, offset, err
	}
	return buf[:nr], offset + int64(nr), nil
}
