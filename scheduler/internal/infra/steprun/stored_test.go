// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"errors"
	"io"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// Every way of writing keeps to the limits: io.WriteString and io.Copy look for other methods.
func TestBuffersKeepTheirLimits(t *testing.T) {
	w := &pageWriter{max: 10}
	if _, err := io.WriteString(w, strings.Repeat("x", 20)); err != nil {
		t.Errorf("the first write is taken whatever its size: %v", err)
	}
	if _, err := io.WriteString(w, "y"); !errors.Is(err, errPageFull) {
		t.Errorf("a write past the limit: %v, want errPageFull", err)
	}
	if _, err := io.Copy(&limitBuffer{max: 10}, strings.NewReader(strings.Repeat("x", 11))); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("copy past the limit: %v, want ErrArchiveTooLarge", err)
	}
}

func TestSpanOf(t *testing.T) {
	steps := []string{"01-fetch", "02-build", "03-unit-test"}
	for name, want := range map[string]string{
		"build/spans/a.json": "02-build a", "02-build/spans/a.json": "02-build a", "unit-test/spans/b.json": "03-unit-test b",
		"other/spans/a.json": "", "build/a.json": "", "build/spans/a.txt": "", "build/spans/x/a.json": "", "build/spans/.json": "",
	} {
		got := ""
		if step, span, ok := spanOf(name, steps); ok {
			got = step + " " + span
		}
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

type httpError int

func (e httpError) Error() string       { return "http" }
func (e httpError) HTTPStatusCode() int { return int(e) }

// Only an answer that says no ends a submission; anything else may have left a task behind.
func TestRefusedSubmission(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{{rootdomain.ErrForbidden, true}, {rootdomain.ErrValidation, true}, {httpError(400), true}, {httpError(403), true},
		{httpError(408), false}, {httpError(429), false}, {httpError(500), false}, {errors.New("connection reset"), false}} {
		if got := refused(c.err); got != c.want {
			t.Errorf("refused(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
