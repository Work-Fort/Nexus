// SPDX-License-Identifier: Apache-2.0

// Package vmlog reads and writes the on-disk format of a VM's log.
//
// The VM logger writes one record per line of output:
//
//	\x1eL1 <stream> <time> <kind>\t<text>\n
//
// stream is "o" (stdout) or "e" (stderr), time the receive time in Unix
// nanoseconds, and kind "l" for a whole line or "p" for a part that continues
// in the next record of the same stream. text holds no line break.
//
// Any other line is an unframed line, as written by older versions or by a
// runtime that writes the output itself; its stream and time are unknown. A
// file may hold both kinds, and a reader may start at any line.
package vmlog

import (
	"bytes"
	"strconv"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// magic starts every framed record. A record separator never starts ordinary
// output lines in practice, and an unparseable one is read as unframed.
const magic = domain.VMLogMagic

// Streams.
const (
	Stdout = domain.VMLogStdout
	Stderr = domain.VMLogStderr
)

// Record is one line, or part of a line, of a VM's output.
type Record = domain.VMLogRecord

// AppendRecord appends the framed record of text to dst. text must not hold a
// line break.
func AppendRecord(dst []byte, stream string, t time.Time, text []byte, partial bool) []byte {
	dst = append(dst, magic...)
	if stream == Stderr {
		dst = append(dst, 'e')
	} else {
		dst = append(dst, 'o')
	}
	dst = append(dst, ' ')
	dst = strconv.AppendInt(dst, t.UnixNano(), 10)
	if partial {
		dst = append(dst, " p\t"...)
	} else {
		dst = append(dst, " l\t"...)
	}
	dst = append(dst, text...)
	return append(dst, '\n')
}

// Frame splits chunk, read from stream at t, into framed records appended to
// dst. A chunk that does not end in a line break ends with a partial record.
func Frame(dst []byte, stream string, t time.Time, chunk []byte) []byte {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			return AppendRecord(dst, stream, t, chunk, true)
		}
		dst = AppendRecord(dst, stream, t, chunk[:i], false)
		chunk = chunk[i+1:]
	}
	return dst
}

// ParseLine reads one line of a log; see domain.ParseVMLogLine.
func ParseLine(line []byte, offset int64) Record { return domain.ParseVMLogLine(line, offset) }

// Parse splits data, read from offset base, into records; see domain.ParseVMLog.
func Parse(data []byte, base int64) (recs []Record, rest int) { return domain.ParseVMLog(data, base) }

// Plain returns records as the plain text the VM wrote; see domain.PlainVMLog.
func Plain(recs []Record) []string { return domain.PlainVMLog(recs) }
