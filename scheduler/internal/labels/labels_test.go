package labels

import (
	"errors"
	"strings"
	"testing"
)

func TestSelectorMatches(t *testing.T) {
	l := Set{"role": "head", "link": "usb4", "gen": "2"}
	cases := []struct {
		sel  string
		want bool
	}{
		{"", true},
		{"   ", true},
		{"role=head", true},
		{"role==head", true},
		{"role = head", true},
		{"role=peripheral", false},
		{"missing=x", false},
		{"role!=peripheral", true},
		{"role!=head", false},
		{"missing!=x", true}, // != matches when the key is absent
		{"role in (head,peripheral)", true},
		{"role in (a, b)", false},
		{"missing in (a)", false},
		{"role notin (a,b)", true},
		{"role notin (head)", false},
		{"missing notin (a)", true}, // notin matches when the key is absent
		{"role", true},
		{"missing", false},
		{"!missing", true},
		{"!role", false},
		{"role=head,link=usb4", true},
		{"role=head,link=eth", false},
		{"role=head, !missing, gen in (1,2)", true},
		{"role=head,missing", false},
		{"example.com/team=x", false},
		{"role=,", false},
	}
	for _, c := range cases {
		sel, err := Parse(c.sel)
		if c.sel == "role=," {
			if err == nil {
				t.Errorf("%q: want a parse error", c.sel)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.sel, err)
			continue
		}
		if got := sel.Matches(l); got != c.want {
			t.Errorf("%q on %v: got %v want %v", c.sel, l, got, c.want)
		}
	}
}

func TestEmptyValueAndPrefix(t *testing.T) {
	sel, err := Parse("a=")
	if err != nil {
		t.Fatal(err)
	}
	if !sel.Matches(Set{"a": ""}) || sel.Matches(Set{"a": "x"}) || sel.Matches(Set{}) {
		t.Error("a= matches only an empty value")
	}
	sel, err = Parse("example.com/team in (x,y)")
	if err != nil {
		t.Fatal(err)
	}
	if !sel.Matches(Set{"example.com/team": "y"}) {
		t.Error("prefixed key")
	}
}

func TestParseErrorsCarryPosition(t *testing.T) {
	cases := []struct {
		text string
		pos  int
		frag string
	}{
		{"role=head,", 10, "missing after the comma"},
		{"role=head,,x", 10, "expected a label key"},
		{"role=he ad", 8, "expected , or the end"},
		{"=head", 0, "expected a label key"},
		{"role=-x", 5, "must start and end"},
		{"role=x-", 5, "must start and end"},
		{"role=" + strings.Repeat("a", 64), 5, "longer than 63"},
		{"-bad=x", 0, "must start and end"},
		{strings.Repeat("a", 64) + "=x", 0, "longer than 63"},
		{"a/b/c=x", 0, "must start and end"},
		{"/b=x", 0, "prefix before / is empty"},
		{"Up.Case/b=x", 0, "prefix must be a DNS name"},
		{"role in head", 8, "expected ( after in"},
		{"role in (a,b", 12, "not closed"},
		{"role in (a;b)", 10, "expected , or ) in the list"},
		{"role in ()", 9, "at least one value"},
		{"role notin", 10, "expected ( after notin"},
		{"role foo (a)", 5, "expected =, ==, !=, in or notin"},
		{"role !x", 5, "expected != after the key"},
		{"role=a,b=c d", 11, "expected , or the end"},
		{"!", 1, "a label key is missing"},
		{"!role=x", 5, "expected , or the end"},
		{"role=(a)", 5, "expected , or the end"},
	}
	for _, c := range cases {
		_, err := Parse(c.text)
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("%q: want a ParseError, got %v", c.text, err)
			continue
		}
		if pe.Pos != c.pos || !strings.Contains(pe.Msg, c.frag) {
			t.Errorf("%q: got pos %d %q, want pos %d containing %q", c.text, pe.Pos, pe.Msg, c.pos, c.frag)
		}
		if !strings.Contains(err.Error(), "position") {
			t.Errorf("%q: error text has no position: %v", c.text, err)
		}
	}
}

func TestStringRoundTrip(t *testing.T) {
	for _, in := range []string{"role=head", "role==head,!x", "a!=b,c in (d,e),f notin (g),h"} {
		sel, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(sel.String())
		if err != nil {
			t.Fatalf("%q -> %q: %v", in, sel.String(), err)
		}
		if again.String() != sel.String() {
			t.Errorf("%q: %q != %q", in, again.String(), sel.String())
		}
	}
}

func TestSetValidate(t *testing.T) {
	if err := (Set{"role": "head", "example.com/x": "", "a_b.c-d": "1.0"}).Validate(); err != nil {
		t.Error(err)
	}
	for _, bad := range []Set{{"": "x"}, {"role": "has space"}, {"role": "-x"}, {"a b": "x"}, {"role": strings.Repeat("a", 64)}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%v: want an error", bad)
		}
	}
}

func TestMergeAndString(t *testing.T) {
	m := Merge(Set{"a": "1", "b": "2"}, Set{"b": "3", "c": "4"})
	if m.String() != "a=1,b=3,c=4" {
		t.Error(m.String())
	}
	if Merge(nil, nil) != nil {
		t.Error("nil")
	}
}
