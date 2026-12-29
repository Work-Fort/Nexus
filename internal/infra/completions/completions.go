// SPDX-License-Identifier: Apache-2.0

// Package completions answers slash-command completion requests
// (workfort.common.v1.SlashCommand.completions_endpoint): it reads the query, ranks the
// candidates the caller may see and writes a workfort.common.v1.SlashCommandCompletionsResponse.
package completions

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
)

const (
	// MaxQueryBytes is the longest q, in bytes of UTF-8.
	MaxQueryBytes = 256
	// MaxLimit is the largest limit, and the default when limit is absent.
	MaxLimit = 15
)

// Query is a parsed completion request.
type Query struct {
	Q     string
	Limit int
}

// Parse reads q and limit. q must be valid UTF-8 of at most MaxQueryBytes bytes; limit, when
// given, an integer from 1 to MaxLimit.
func Parse(r *http.Request) (Query, error) {
	v := r.URL.Query()
	q := v.Get("q")
	if len(q) > MaxQueryBytes {
		return Query{}, errors.New("q is longer than 256 bytes")
	}
	if !utf8.ValidString(q) {
		return Query{}, errors.New("q is not valid UTF-8")
	}
	limit := MaxLimit
	if raw := v.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxLimit {
			return Query{}, errors.New("limit must be an integer from 1 to 15")
		}
		limit = n
	}
	return Query{Q: strings.TrimSpace(q), Limit: limit}, nil
}

// Candidate is one item the caller may see, with the values a query matches against (its
// id first).
type Candidate struct {
	Item *commonv1.SlashCommandCompletion
	Keys []string
}

// Rank orders the candidates for q and keeps at most limit: an exact match of a key first,
// then a case-insensitive exact match, a prefix and a substring match. Candidates of the same
// rank keep their order. An empty q matches every candidate. Candidates with the same id are
// kept once.
func Rank(q string, cands []Candidate, limit int) []*commonv1.SlashCommandCompletion {
	const none = 4
	lq := strings.ToLower(q)
	tiers := make([][]*commonv1.SlashCommandCompletion, none)
	seen := map[string]bool{}
	for _, c := range cands {
		if c.Item == nil || c.Item.GetId() == "" || seen[c.Item.GetId()] {
			continue
		}
		best := none
		for _, k := range c.Keys {
			if k == "" {
				continue
			}
			lk := strings.ToLower(k)
			t := none
			switch {
			case q == "" || k == q:
				t = 0
			case lk == lq:
				t = 1
			case strings.HasPrefix(lk, lq):
				t = 2
			case strings.Contains(lk, lq):
				t = 3
			}
			best = min(best, t)
		}
		if best == none {
			continue
		}
		seen[c.Item.GetId()] = true
		tiers[best] = append(tiers[best], c.Item)
	}
	out := make([]*commonv1.SlashCommandCompletion, 0, limit)
	for _, t := range tiers {
		for _, it := range t {
			if len(out) == limit {
				return out
			}
			out = append(out, it)
		}
	}
	return out
}

// Clean makes s one line of plain text of at most n runes.
func Clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n])
	}
	return s
}

// Write answers items as a SlashCommandCompletionsResponse. The answer depends on the caller,
// so it is never cached.
func Write(w http.ResponseWriter, items []*commonv1.SlashCommandCompletion) {
	body, err := wire.Marshal(&commonv1.SlashCommandCompletionsResponse{Items: items})
	if err != nil {
		http.Error(w, "completions encode failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Authorization, Cookie")
	_, _ = w.Write(append(body, '\n'))
}

// BadRequest answers a refused query.
func BadRequest(w http.ResponseWriter, err error) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, err.Error(), http.StatusBadRequest)
}

// Tone maps a lifecycle state to a badge tone.
func Tone(state string) string {
	switch state {
	case "running", "done", "served", "serving":
		return "success"
	case "pending", "queued", "created", "starting", "placed", "paused":
		return "info"
	case "failed", "error", "crashed":
		return "danger"
	case "cancelled", "canceled", "stopping", "draining", "held":
		return "warning"
	}
	return "neutral"
}
