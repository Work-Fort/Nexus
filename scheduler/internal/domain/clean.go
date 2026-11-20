package domain

import (
	"encoding/json"
	"math"
	"regexp"
	"sort"
)

// The cleaning and splitting rules are those of the hand-run results notifier that nexus
// replaces: a value is kept only if it is a number, a boolean or a short id-like string.
var (
	idLikeRE   = regexp.MustCompile(`^[A-Za-z0-9._:+-]{1,48}$`)
	spanNameRE = regexp.MustCompile(`^[A-Za-z0-9._:+@-]{1,160}$`) // e.g. exp1-<case>-rep1-B-none@<tag>
	pathLikeRE = regexp.MustCompile(`^[A-Za-z0-9._/+-]{1,240}$`)
	partRE     = regexp.MustCompile(`^[0-9]{1,3}/[0-9]{1,3}$`)
	noiseRE    = regexp.MustCompile(`(?i)(^|_)(warmup|draft|spec|global|component_cache_global|categories)`)
)

// IDLike reports whether s is a short id-like string.
func IDLike(s string) bool { return idLikeRE.MatchString(s) }

// ValidSpanName reports whether s can be a span name.
func ValidSpanName(s string) bool { return spanNameRE.MatchString(s) }

// Clean keeps numbers, booleans and short id-like strings, in maps and short lists up to
// three levels deep, and drops everything else. The second result is false when v is dropped.
func Clean(v any) (any, bool) { return clean(v, 0) }

func clean(v any, depth int) (any, bool) {
	switch x := v.(type) {
	case nil:
		return nil, false
	case bool:
		return x, true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, false
		}
		return math.Round(x*1000) / 1000, true
	case int:
		return x, true
	case int64:
		return x, true
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return nil, false
		}
		return math.Round(f*1000) / 1000, true
	case string:
		if idLikeRE.MatchString(x) {
			return x, true
		}
	case map[string]any:
		if depth >= 3 {
			return nil, false
		}
		out := make(map[string]any, len(x))
		for k, val := range x {
			if !idLikeRE.MatchString(k) {
				continue
			}
			c, ok := clean(val, depth+1)
			if !ok {
				continue
			}
			if m, isMap := c.(map[string]any); isMap && len(m) == 0 {
				continue
			}
			out[k] = c
		}
		return out, true
	case []any:
		if depth >= 3 || len(x) > 8 {
			return nil, false
		}
		out := make([]any, 0, len(x))
		for _, val := range x {
			if c, ok := clean(val, depth+1); ok {
				out = append(out, c)
			}
		}
		return out, true
	}
	return nil, false
}

// CleanMap is Clean for a top-level map; it never returns nil.
func CleanMap(m map[string]any) map[string]any {
	c, ok := Clean(m)
	if out, isMap := c.(map[string]any); ok && isMap {
		return out
	}
	return map[string]any{}
}

// DropNoise removes fields that only add bulk (warm-up, draft and global cache counters).
func DropNoise(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if noiseRE.MatchString(k) {
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			v = DropNoise(sub)
		}
		out[k] = v
	}
	return out
}

// SplitParts splits a map into top-level chunks whose JSON stays under limit bytes. Each
// chunk is valid JSON on its own.
func SplitParts(m map[string]any, limit int) []map[string]any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []map[string]any
	cur := map[string]any{}
	size := 2
	for _, k := range keys {
		b, err := json.Marshal(m[k])
		if err != nil {
			continue
		}
		add := len(k) + len(b) + 4
		if len(cur) > 0 && size+add > limit {
			parts = append(parts, cur)
			cur, size = map[string]any{}, 2
		}
		cur[k] = m[k]
		size += add
	}
	if len(cur) > 0 {
		parts = append(parts, cur)
	}
	return parts
}

// CleanSpan turns a raw span into what may be stored, returned and posted.
func CleanSpan(raw map[string]any) map[string]any {
	out := DropNoise(CleanMap(raw))
	delete(out, "span")
	return out
}

// SafeBody builds a notification body: cleaned values, plus a results path, a span name and
// a part marker when they have the expected shape.
func SafeBody(body map[string]any) map[string]any {
	out := CleanMap(body)
	if s, ok := body["results"].(string); ok && pathLikeRE.MatchString(s) {
		out["results"] = s
	}
	if s, ok := body["span"].(string); ok && spanNameRE.MatchString(s) {
		out["span"] = s
	}
	if s, ok := body["part"].(string); ok && partRE.MatchString(s) {
		out["part"] = s
	}
	return out
}

// SafeTitle strips control characters from a notification title and caps its length.
func SafeTitle(s string) string {
	s = ctrlRE.ReplaceAllString(s, "")
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}
