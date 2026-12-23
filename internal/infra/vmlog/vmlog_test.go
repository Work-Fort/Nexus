// SPDX-License-Identifier: Apache-2.0
package vmlog

import (
	"slices"
	"testing"
	"time"
)

func TestFrameAndParse(t *testing.T) {
	at := time.Unix(1700000000, 123).UTC()
	var data []byte
	data = append(data, "old line\r\n"...)
	data = Frame(data, Stdout, at, []byte("a\nb"))
	data = Frame(data, Stderr, at, []byte("\x1eL1 not a header\n"))
	data = Frame(data, Stdout, at, []byte("c\n"))
	data = append(data, "unterminated"...)

	recs, rest := Parse(data, 100)
	if rest != len("unterminated") {
		t.Errorf("rest = %d", rest)
	}
	want := []Record{
		{Text: []byte("old line"), Offset: 100},
		{Stream: Stdout, Time: at, Text: []byte("a")},
		{Stream: Stdout, Time: at, Text: []byte("b"), Partial: true},
		{Stream: Stderr, Time: at, Text: []byte("\x1eL1 not a header")},
		{Stream: Stdout, Time: at, Text: []byte("c")},
	}
	if len(recs) != len(want) {
		t.Fatalf("records = %+v", recs)
	}
	for i, w := range want {
		r := recs[i]
		if r.Stream != w.Stream || !r.Time.Equal(w.Time) || string(r.Text) != string(w.Text) || r.Partial != w.Partial {
			t.Errorf("record %d = %+v, want %+v", i, r, w)
		}
		if i > 0 && r.Offset <= recs[i-1].Offset {
			t.Errorf("record %d offset %d not after %d", i, r.Offset, recs[i-1].Offset)
		}
		// Every offset starts a line that parses to the same record.
		again, _ := Parse(data[r.Offset-100:], r.Offset)
		if string(again[0].Text) != string(r.Text) || again[0].Offset != r.Offset {
			t.Errorf("record %d does not resume at its offset", i)
		}
	}
	if got := Plain(recs); !slices.Equal(got, []string{"old line", "a", "b\x1eL1 not a header", "c"}) {
		t.Errorf("Plain = %q", got)
	}
}

func TestBrokenHeaderIsUnframed(t *testing.T) {
	for _, line := range []string{"\x1eL1 x 1 l\tt", "\x1eL1 o y l\tt", "\x1eL1 o 1 q\tt", "\x1eL1 o 1 l"} {
		if r := ParseLine([]byte(line), 0); r.Stream != "" || string(r.Text) != line {
			t.Errorf("%q = %+v, want unframed", line, r)
		}
	}
}
