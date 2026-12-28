// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"bytes"
	"strconv"
	"time"
)

// The read side of the on-disk VM log format; internal/infra/vmlog documents
// the format and writes it.

// VMLogMagic starts every framed record.
const VMLogMagic = "\x1eL1 "

// Streams of a VM's output.
const (
	VMLogStdout = "stdout"
	VMLogStderr = "stderr"
)

// VMLogRecord is one line, or part of a line, of a VM's output.
type VMLogRecord struct {
	// Stream is Stdout, Stderr, or "" when unknown.
	Stream string
	// Time is when the line was received; zero when unknown.
	Time time.Time
	// Text is the line without its line break.
	Text []byte
	// Partial reports that the line continues in the next record of the same
	// stream.
	Partial bool
	// Offset is where the record starts in the file it was read from.
	Offset int64
}

// ParseVMLogLine reads one line of a log, without its line break, that starts at
// offset. A trailing CR of an unframed line is dropped.
func ParseVMLogLine(line []byte, offset int64) VMLogRecord {
	if r, ok := parseFramedVMLog(line); ok {
		r.Offset = offset
		return r
	}
	return VMLogRecord{Text: bytes.TrimSuffix(line, []byte("\r")), Offset: offset}
}

func parseFramedVMLog(line []byte) (VMLogRecord, bool) {
	rest, ok := bytes.CutPrefix(line, []byte(VMLogMagic))
	if !ok {
		return VMLogRecord{}, false
	}
	head, text, ok := bytes.Cut(rest, []byte("\t"))
	if !ok {
		return VMLogRecord{}, false
	}
	f := bytes.Split(head, []byte(" "))
	if len(f) != 3 || len(f[0]) != 1 || len(f[2]) != 1 {
		return VMLogRecord{}, false
	}
	var r VMLogRecord
	switch f[0][0] {
	case 'o':
		r.Stream = VMLogStdout
	case 'e':
		r.Stream = VMLogStderr
	default:
		return VMLogRecord{}, false
	}
	ns, err := strconv.ParseInt(string(f[1]), 10, 64)
	if err != nil {
		return VMLogRecord{}, false
	}
	r.Time = time.Unix(0, ns).UTC()
	switch f[2][0] {
	case 'l':
	case 'p':
		r.Partial = true
	default:
		return VMLogRecord{}, false
	}
	r.Text = text
	return r, true
}

// ParseVMLog splits data, read from offset base, into records. A last line without
// a line break is not returned; rest is its length, to be read again later.
func ParseVMLog(data []byte, base int64) (recs []VMLogRecord, rest int) {
	off := 0
	for {
		i := bytes.IndexByte(data[off:], '\n')
		if i < 0 {
			return recs, len(data) - off
		}
		recs = append(recs, ParseVMLogLine(data[off:off+i], base+int64(off)))
		off += i + 1
	}
}

// PlainVMLog returns records as the plain text the VM wrote: parts of a line are
// joined, and every whole line ends with a line break.
func PlainVMLog(recs []VMLogRecord) []string {
	var out []string
	var cur []byte
	open := false
	for _, r := range recs {
		cur = append(cur, r.Text...)
		open = true
		if !r.Partial {
			out = append(out, string(cur))
			cur, open = cur[:0], false
		}
	}
	if open {
		out = append(out, string(cur))
	}
	return out
}
