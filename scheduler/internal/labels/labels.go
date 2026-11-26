// Package labels holds machine labels and the selectors that pick machines by them. The
// syntax and the matching follow Kubernetes labels and label selectors: a key is an optional
// DNS prefix and a slash and a name of up to 63 characters; a value is up to 63 characters;
// a selector is requirements separated by commas (AND): key=v, key==v, key!=v, key in (a,b),
// key notin (a,b), key (the key exists) and !key (it does not). Standard library only.
package labels

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Set is the labels of one machine.
type Set map[string]string

var (
	namePartRE = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
	prefixRE   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// ValidKey reports why s is not a label key, or "" when it is: an optional prefix (a DNS
// subdomain of up to 253 characters) and "/", then a name of 1 to 63 characters that starts
// and ends with a letter or digit and holds only letters, digits, "-", "_" and ".".
func ValidKey(s string) string {
	name := s
	if i := strings.IndexByte(s, '/'); i >= 0 {
		prefix := s[:i]
		name = s[i+1:]
		switch {
		case prefix == "":
			return "the prefix before / is empty"
		case len(prefix) > 253:
			return "the prefix is longer than 253 characters"
		case !prefixRE.MatchString(prefix):
			return "the prefix must be a DNS name of lowercase letters, digits, - and ."
		}
	}
	switch {
	case name == "":
		return "the name is empty"
	case len(name) > 63:
		return "the name is longer than 63 characters"
	case !namePartRE.MatchString(name):
		return "the name must start and end with a letter or digit and hold only letters, digits, -, _ and ."
	}
	return ""
}

// ValidValue reports why s is not a label value, or "" when it is: empty, or up to 63
// characters that start and end with a letter or digit and hold only letters, digits, "-",
// "_" and ".".
func ValidValue(s string) string {
	switch {
	case s == "":
		return ""
	case len(s) > 63:
		return "longer than 63 characters"
	case !namePartRE.MatchString(s):
		return "must start and end with a letter or digit and hold only letters, digits, -, _ and ."
	}
	return ""
}

// Validate checks every key and value of s.
func (s Set) Validate() error {
	for _, k := range s.Keys() {
		if why := ValidKey(k); why != "" {
			return fmt.Errorf("label key %q: %s", k, why)
		}
		if why := ValidValue(s[k]); why != "" {
			return fmt.Errorf("label %q: value %q %s", k, s[k], why)
		}
	}
	return nil
}

// Keys returns the keys in order.
func (s Set) Keys() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// String is the set as key=value pairs in key order, separated by commas.
func (s Set) String() string {
	parts := make([]string, 0, len(s))
	for _, k := range s.Keys() {
		parts = append(parts, k+"="+s[k])
	}
	return strings.Join(parts, ",")
}

// Merge returns base with over laid on top: a key of over wins.
func Merge(base, over Set) Set {
	if len(base) == 0 && len(over) == 0 {
		return nil
	}
	out := Set{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

// Op is the operator of one requirement.
type Op int

const (
	OpEquals Op = iota
	OpNotEquals
	OpIn
	OpNotIn
	OpExists
	OpNotExists
)

// Requirement is one comma-separated part of a selector.
type Requirement struct {
	Key    string
	Op     Op
	Values []string
}

func (r Requirement) matches(s Set) bool {
	v, has := s[r.Key]
	switch r.Op {
	case OpExists:
		return has
	case OpNotExists:
		return !has
	case OpEquals, OpIn:
		return has && contains(r.Values, v)
	default: // OpNotEquals, OpNotIn: a missing key matches, as in Kubernetes
		return !has || !contains(r.Values, v)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (r Requirement) String() string {
	switch r.Op {
	case OpExists:
		return r.Key
	case OpNotExists:
		return "!" + r.Key
	case OpEquals:
		return r.Key + "=" + r.Values[0]
	case OpNotEquals:
		return r.Key + "!=" + r.Values[0]
	case OpIn:
		return r.Key + " in (" + strings.Join(r.Values, ",") + ")"
	}
	return r.Key + " notin (" + strings.Join(r.Values, ",") + ")"
}

// Selector is a parsed label selector. The empty selector matches every set.
type Selector struct {
	Requirements []Requirement
}

// Empty reports whether s has no requirement.
func (s Selector) Empty() bool { return len(s.Requirements) == 0 }

// Matches reports whether every requirement holds for the labels.
func (s Selector) Matches(l Set) bool {
	for _, r := range s.Requirements {
		if !r.matches(l) {
			return false
		}
	}
	return true
}

// String is the selector in a canonical form that Parse reads back.
func (s Selector) String() string {
	parts := make([]string, len(s.Requirements))
	for i, r := range s.Requirements {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}

// ParseError is a selector that does not parse. Pos is the 0-based byte offset of the
// problem in the text.
type ParseError struct {
	Text string
	Pos  int
	Msg  string
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("selector %q: at position %d: %s", e.Text, e.Pos, e.Msg)
}

type parser struct {
	text string
	pos  int
}

func (p *parser) fail(pos int, format string, a ...any) error {
	return &ParseError{Text: p.text, Pos: pos, Msg: fmt.Sprintf(format, a...)}
}

func (p *parser) skip() {
	for p.pos < len(p.text) && (p.text[p.pos] == ' ' || p.text[p.pos] == '\t') {
		p.pos++
	}
}

func (p *parser) atEnd() bool { return p.pos >= len(p.text) }

func (p *parser) peek() byte {
	if p.atEnd() {
		return 0
	}
	return p.text[p.pos]
}

func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/'
}

func (p *parser) token() (string, int) {
	start := p.pos
	for p.pos < len(p.text) && isTokenByte(p.text[p.pos]) {
		p.pos++
	}
	return p.text[start:p.pos], start
}

// Parse reads a selector. The empty text (or only spaces) is the selector that matches all.
func Parse(text string) (Selector, error) {
	p := &parser{text: text}
	var sel Selector
	p.skip()
	if p.atEnd() {
		return sel, nil
	}
	for {
		r, err := p.requirement()
		if err != nil {
			return Selector{}, err
		}
		sel.Requirements = append(sel.Requirements, r)
		p.skip()
		if p.atEnd() {
			return sel, nil
		}
		if p.peek() != ',' {
			return Selector{}, p.fail(p.pos, "expected , or the end, found %q", string(p.peek()))
		}
		p.pos++
		p.skip()
		if p.atEnd() {
			return Selector{}, p.fail(p.pos, "a requirement is missing after the comma")
		}
	}
}

func (p *parser) key() (string, error) {
	key, at := p.token()
	if key == "" {
		if p.atEnd() {
			return "", p.fail(p.pos, "a label key is missing")
		}
		return "", p.fail(p.pos, "expected a label key, found %q", string(p.peek()))
	}
	if why := ValidKey(key); why != "" {
		return "", p.fail(at, "label key %q: %s", key, why)
	}
	return key, nil
}

func (p *parser) value() (string, error) {
	v, at := p.token()
	if why := ValidValue(v); why != "" {
		return "", p.fail(at, "label value %q %s", v, why)
	}
	return v, nil
}

func (p *parser) requirement() (Requirement, error) {
	if p.peek() == '!' {
		p.pos++
		p.skip()
		key, err := p.key()
		if err != nil {
			return Requirement{}, err
		}
		return Requirement{Key: key, Op: OpNotExists}, nil
	}
	key, err := p.key()
	if err != nil {
		return Requirement{}, err
	}
	p.skip()
	switch c := p.peek(); {
	case p.atEnd() || c == ',':
		return Requirement{Key: key, Op: OpExists}, nil
	case c == '=':
		p.pos++
		if p.peek() == '=' {
			p.pos++
		}
		p.skip()
		v, err := p.value()
		if err != nil {
			return Requirement{}, err
		}
		return Requirement{Key: key, Op: OpEquals, Values: []string{v}}, nil
	case c == '!':
		if p.pos+1 >= len(p.text) || p.text[p.pos+1] != '=' {
			return Requirement{}, p.fail(p.pos, "expected != after the key")
		}
		p.pos += 2
		p.skip()
		v, err := p.value()
		if err != nil {
			return Requirement{}, err
		}
		return Requirement{Key: key, Op: OpNotEquals, Values: []string{v}}, nil
	}
	word, at := p.token()
	var op Op
	switch word {
	case "in":
		op = OpIn
	case "notin":
		op = OpNotIn
	default:
		if word == "" {
			return Requirement{}, p.fail(p.pos, "expected =, ==, !=, in, notin, a comma or the end after %q, found %q", key, string(p.peek()))
		}
		return Requirement{}, p.fail(at, "expected =, ==, !=, in or notin after %q, found %q", key, word)
	}
	p.skip()
	if p.peek() != '(' {
		return Requirement{}, p.fail(p.pos, "expected ( after %s", word)
	}
	p.pos++
	var vals []string
	for {
		p.skip()
		v, err := p.value()
		if err != nil {
			return Requirement{}, err
		}
		vals = append(vals, v)
		p.skip()
		switch p.peek() {
		case ',':
			p.pos++
		case ')':
			p.pos++
			if len(vals) == 1 && vals[0] == "" {
				return Requirement{}, p.fail(p.pos-1, "%s needs at least one value", word)
			}
			return Requirement{Key: key, Op: op, Values: vals}, nil
		default:
			if p.atEnd() {
				return Requirement{}, p.fail(p.pos, "the list after %s is not closed with )", word)
			}
			return Requirement{}, p.fail(p.pos, "expected , or ) in the list, found %q", string(p.peek()))
		}
	}
}
