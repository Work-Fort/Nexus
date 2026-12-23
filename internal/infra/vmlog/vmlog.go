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
)

// magic starts every framed record. A record separator never starts ordinary
// output lines in practice, and an unparseable one is read as unframed.
const magic = "\x1eL1 "

// Streams.
const (
	Stdout = "stdout"
	Stderr = "stderr"
)

// Record is one line, or part of a line, of a VM's output.
type Record struct {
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

// ParseLine reads one line of a log, without its line break, that starts at
// offset. A trailing CR of an unframed line is dropped.
func ParseLine(line []byte, offset int64) Record {
	if r, ok := parseFramed(line); ok {
		r.Offset = offset
		return r
	}
	return Record{Text: bytes.TrimSuffix(line, []byte("\r")), Offset: offset}
}

func parseFramed(line []byte) (Record, bool) {
	rest, ok := bytes.CutPrefix(line, []byte(magic))
	if !ok {
		return Record{}, false
	}
	head, text, ok := bytes.Cut(rest, []byte("\t"))
	if !ok {
		return Record{}, false
	}
	f := bytes.Split(head, []byte(" "))
	if len(f) != 3 || len(f[0]) != 1 || len(f[2]) != 1 {
		return Record{}, false
	}
	var r Record
	switch f[0][0] {
	case 'o':
		r.Stream = Stdout
	case 'e':
		r.Stream = Stderr
	default:
		return Record{}, false
	}
	ns, err := strconv.ParseInt(string(f[1]), 10, 64)
	if err != nil {
		return Record{}, false
	}
	r.Time = time.Unix(0, ns).UTC()
	switch f[2][0] {
	case 'l':
	case 'p':
		r.Partial = true
	default:
		return Record{}, false
	}
	r.Text = text
	return r, true
}

// Parse splits data, read from offset base, into records. A last line without
// a line break is not returned; rest is its length, to be read again later.
func Parse(data []byte, base int64) (recs []Record, rest int) {
	off := 0
	for {
		i := bytes.IndexByte(data[off:], '\n')
		if i < 0 {
			return recs, len(data) - off
		}
		recs = append(recs, ParseLine(data[off:off+i], base+int64(off)))
		off += i + 1
	}
}

// Plain returns records as the plain text the VM wrote: parts of a line are
// joined, and every whole line ends with a line break.
func Plain(recs []Record) []string {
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
