package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	imageLineRE = regexp.MustCompile(`^Image=\S+:[0-9]+\.[0-9]+\.[0-9]+$`)
	trailRE     = regexp.MustCompile(`\s*\\\s*$`)
	imageRefRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9./-]*:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	imageNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9./-]{0,199}$`)
	localTagRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	stampRE     = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// SHA256Text is the sha256 of text, in hexadecimal.
func SHA256Text(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// ValidSHA256 reports whether s is 64 hexadecimal digits.
func ValidSHA256(s string) bool { return sha256RE.MatchString(s) }

// ValidImageName reports whether s can be the repository name of local images.
func ValidImageName(s string) bool { return imageNameRE.MatchString(s) && !strings.Contains(s, "..") }

// ValidImageID reports whether s is an image id: 64 hexadecimal digits.
func ValidImageID(s string) bool { return sha256RE.MatchString(s) }

// ValidImageRef reports whether s is an image reference: a name and a tag.
func ValidImageRef(s string) bool { return imageRefRE.MatchString(s) }

// ValidStamp reports whether s is "YYYY-MM-DD HH:MM:SS".
func ValidStamp(s string) bool { return stampRE.MatchString(s) }

func renderErr(msg string) error { return &ValidationError{Problems: []string{msg}} }

// execBlock finds the single "Exec=gufo serve" command and its continuation lines.
func execBlock(lines []string) (start, end int, err error) {
	start = -1
	for i, l := range lines {
		if strings.HasPrefix(l, "Exec=") {
			if start >= 0 {
				return 0, 0, renderErr("the baseline unit has more than one Exec= line")
			}
			start = i
		}
	}
	if start < 0 || !strings.HasPrefix(lines[start], "Exec=gufo serve ") {
		return 0, 0, renderErr("the baseline unit does not have exactly one 'Exec=gufo serve' line")
	}
	end = start
	for strings.HasSuffix(strings.TrimRight(lines[end], " \t"), `\`) {
		end++
		if end >= len(lines) {
			return 0, 0, renderErr("the baseline unit's Exec= line runs off the end of the file")
		}
	}
	for _, l := range lines[start : end+1] {
		if strings.ContainsAny(l, "\"'`$;|&<>") {
			return 0, 0, renderErr("the baseline unit's Exec= line holds quoting or shell characters; not rendering")
		}
	}
	return start, end, nil
}

func execTokens(lines []string, start, end int) [][]string {
	out := make([][]string, 0, end-start+1)
	for i := start; i <= end; i++ {
		body := trailRE.ReplaceAllString(lines[i], "")
		if i == start {
			body = strings.TrimPrefix(body, "Exec=")
		}
		out = append(out, strings.Fields(body))
	}
	return out
}

// RenderUnit applies a job's server edits to the baseline unit text. A flag the baseline has
// is changed in place; a new flag is added at the end of the command, in name order.
func RenderUnit(baseline string, s ServerSpec) (string, error) {
	if s.Baseline || s.Stopped || s.Any || s.Engine != "" {
		return baseline, nil // a stopped server (or one replaced by an engine) keeps the baseline unit
	}
	lines := strings.Split(baseline, "\n")
	if s.ImageName != "" && s.ImageTag == "" {
		return "", renderErr("server.image_tag: a local image needs a tag")
	}
	if s.ImageTag != "" {
		local := s.ImageName != ""
		if local && (!ValidImageName(s.ImageName) || !localTagRE.MatchString(s.ImageTag)) {
			return "", renderErr("server.image_tag: bad local image")
		}
		if !local && !tagRE.MatchString(s.ImageTag) {
			return "", renderErr("server.image_tag: must look like 0.35.0")
		}
		at := -1
		for i, l := range lines {
			if imageLineRE.MatchString(l) {
				if at >= 0 {
					return "", renderErr("the baseline unit has more than one Image=...:X.Y.Z line")
				}
				at = i
			}
		}
		if at < 0 {
			return "", renderErr("the baseline unit has no Image=...:X.Y.Z line")
		}
		if !local {
			lines[at] = lines[at][:strings.LastIndex(lines[at], ":")+1] + s.ImageTag
		} else {
			// A locally built image: its own repository, and never a registry lookup.
			// Quadlet's Pull= is podman's --pull; "never" fails the start when the image is
			// not in the store.
			lines[at] = "Image=" + s.ImageName + ":" + s.ImageTag
			kept := lines[:0:0]
			for i, l := range lines {
				if strings.HasPrefix(strings.TrimSpace(l), "Pull=") {
					if i < at {
						at--
					}
					continue // the baseline's own pull policy does not apply to a local image
				}
				kept = append(kept, l)
			}
			lines = append(append(append([]string{}, kept[:at+1]...), "Pull=never"), kept[at+1:]...)
		}
	}

	start, end, err := execBlock(lines)
	if err != nil {
		return "", err
	}
	toks := execTokens(lines, start, end)
	orig := make([]string, len(toks))
	for i, t := range toks {
		orig[i] = strings.Join(t, " ")
	}
	for _, flag := range s.SortedFlags() {
		edit := s.Flags[flag]
		if !flagRE.MatchString(flag) || (!edit.Remove && !edit.Bare && (!valueRE.MatchString(edit.Value) || strings.HasPrefix(edit.Value, "--"))) {
			return "", renderErr("server.flags: bad flag or value")
		}
		li, ti, n := -1, -1, 0
		for l, t := range toks {
			for k, x := range t {
				if x == flag {
					li, ti = l, k
					n++
				}
			}
		}
		if n > 1 {
			return "", renderErr(flag + " appears more than once in the baseline unit")
		}
		if n == 0 {
			switch {
			case edit.Remove:
			case edit.Bare:
				toks[len(toks)-1] = append(toks[len(toks)-1], flag)
			default:
				toks[len(toks)-1] = append(toks[len(toks)-1], flag, edit.Value)
			}
			continue
		}
		line := toks[li]
		hasVal := ti+1 < len(line) && !strings.HasPrefix(line[ti+1], "--")
		switch {
		case edit.Remove:
			cut := 1
			if hasVal {
				cut = 2
			}
			toks[li] = append(append([]string{}, line[:ti]...), line[ti+cut:]...)
		case edit.Bare:
			if hasVal {
				toks[li] = append(append([]string{}, line[:ti+1]...), line[ti+2:]...)
			}
		case hasVal:
			line[ti+1] = edit.Value
		default:
			toks[li] = append(append(append([]string{}, line[:ti+1]...), edit.Value), line[ti+1:]...)
		}
	}
	var out []string
	for li, t := range toks {
		if len(t) == 0 {
			continue // every flag of this line was removed
		}
		if strings.Join(t, " ") == orig[li] {
			out = append(out, trailRE.ReplaceAllString(lines[start+li], ""))
			continue
		}
		prefix := "  "
		if li == 0 {
			prefix = "Exec="
		}
		out = append(out, prefix+strings.Join(t, " "))
	}
	if len(out) == 0 || !strings.HasPrefix(out[0], "Exec=gufo serve") {
		return "", renderErr("the edits would remove the 'gufo serve' command itself")
	}
	for i := range out[:len(out)-1] {
		out[i] += ` \`
	}
	lines = append(append(append([]string{}, lines[:start]...), out...), lines[end+1:]...)

	if len(s.Volumes) > 0 {
		taken := map[string]bool{}
		last, exec := -1, -1
		for i, l := range lines {
			if strings.HasPrefix(l, "Volume=") {
				last = i
				if parts := strings.Split(l, ":"); len(parts) > 1 {
					taken[parts[1]] = true
				}
			}
			if strings.HasPrefix(l, "Exec=") {
				exec = i
			}
		}
		var add []string
		for _, host := range sortedKeys(s.Volumes) {
			c := s.Volumes[host]
			cpath, _, _ := strings.Cut(c, ":")
			rel, ok := HostRel(host)
			if !ok || !cPathRE.MatchString(cpath) {
				return "", renderErr("server.volumes: bad path")
			}
			if taken[cpath] {
				return "", renderErr("container path " + cpath + " is already mounted in the baseline unit")
			}
			taken[cpath] = true
			add = append(add, "Volume=%h/"+rel+":"+c)
		}
		at := exec
		if last >= 0 {
			at = last + 1
		}
		lines = append(append(append([]string{}, lines[:at]...), add...), lines[at:]...)
	}

	if len(s.Environment) > 0 {
		var err error
		if lines, err = setEnvironment(lines, s.Environment); err != nil {
			return "", err
		}
	}

	// [Service] settings: a setting the baseline has is replaced in place; a new one goes
	// to the end of the section; a unit without the section gets one.
	for _, key := range sortedKeys(s.Service) {
		rule, ok := serviceRules[key]
		if !ok || !rule.re.MatchString(s.Service[key]) {
			return "", renderErr("server.service: bad setting or value")
		}
		line := key + "=" + s.Service[key]
		from, to, found := -1, len(lines), -1
		for i, l := range lines {
			t := strings.TrimSpace(l)
			switch {
			case t == "[Service]":
				from = i
			case from >= 0 && to == len(lines) && strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && i > from:
				to = i
			case from >= 0 && to == len(lines) && strings.HasPrefix(t, key+"="):
				if found >= 0 {
					return "", renderErr(key + " appears more than once in the baseline unit")
				}
				found = i
			}
		}
		switch {
		case found >= 0:
			lines[found] = line
		case from < 0:
			for len(lines) > 0 && lines[len(lines)-1] == "" {
				lines = lines[:len(lines)-1]
			}
			lines = append(lines, "", "[Service]", line, "")
		default:
			at := to
			// after the section's last setting: before any closing comments and blank lines
			for at > from+1 {
				if t := strings.TrimSpace(lines[at-1]); t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
					break
				}
				at--
			}
			lines = append(append(append([]string{}, lines[:at]...), line), lines[at:]...)
		}
	}
	return strings.Join(lines, "\n"), nil
}

// setEnvironment sets the Environment= lines of the [Container] section. A variable the unit
// has is replaced in place, or removed by a null edit; a new one goes after the section's
// last setting, in name order. A null edit for a variable the unit lacks changes nothing.
func setEnvironment(lines []string, env map[string]FlagEdit) ([]string, error) {
	from, to := -1, len(lines)
	for i, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case t == "[Container]":
			from = i
		case from >= 0 && to == len(lines) && strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && i > from:
			to = i
		}
	}
	name := func(l string) (string, bool) {
		t := strings.TrimSpace(l)
		if from < 0 || !strings.HasPrefix(t, "Environment=") {
			return "", false
		}
		n, _, _ := strings.Cut(strings.TrimPrefix(t, "Environment="), "=")
		return n, true
	}
	present := map[string]int{}
	for i := from + 1; from >= 0 && i < to; i++ {
		if n, ok := name(lines[i]); ok {
			present[n]++
		}
	}
	var add []string
	for _, n := range sortedKeys(env) {
		edit := env[n]
		if present[n] > 1 {
			return nil, renderErr("Environment " + n + " appears more than once in the baseline unit")
		}
		if present[n] == 0 && !edit.Remove {
			add = append(add, "Environment="+n+"="+edit.Value)
		}
	}
	if from < 0 {
		if len(add) > 0 {
			return nil, renderErr("the baseline unit has no [Container] section")
		}
		return lines, nil // only removals, and nothing to remove
	}
	// insert before the trailing comments and blank lines of the section
	at := to
	for at > from+1 {
		if t := strings.TrimSpace(lines[at-1]); t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			break
		}
		at--
	}
	var out []string
	for i, l := range lines {
		if i == at {
			out = append(out, add...)
		}
		if n, ok := name(l); ok && i > from && i < to {
			if edit, set := env[n]; set {
				if !edit.Remove {
					out = append(out, "Environment="+n+"="+edit.Value)
				}
				continue
			}
		}
		out = append(out, l)
	}
	if at == len(lines) {
		out = append(out, add...)
	}
	return out, nil
}

// UnitSummary is what a unit says about the server it starts.
type UnitSummary struct {
	Image       string
	Sessions    int
	Context     int
	ServerFlags string // "image=<tag> <the serve arguments>"
}

// SummarizeUnit reads the image and the serve flags from unit text.
func SummarizeUnit(unit string) (UnitSummary, error) {
	lines := strings.Split(unit, "\n")
	start, end, err := execBlock(lines)
	if err != nil {
		return UnitSummary{}, err
	}
	var flat []string
	for _, t := range execTokens(lines, start, end) {
		flat = append(flat, t...)
	}
	var sum UnitSummary
	for _, l := range lines {
		if strings.HasPrefix(l, "Image=") {
			sum.Image = strings.TrimPrefix(l, "Image=")
			break
		}
	}
	val := func(flag string) int {
		for i, x := range flat {
			if x == flag && i+1 < len(flat) {
				n, _ := strconv.Atoi(flat[i+1])
				return n
			}
		}
		return 0
	}
	sum.Sessions, sum.Context = val("--sessions"), val("--context")
	tag := sum.Image[strings.LastIndex(sum.Image, ":")+1:]
	rest := ""
	if len(flat) > 2 {
		rest = strings.Join(flat[2:], " ")
	}
	sum.ServerFlags = fmt.Sprintf("image=%s %s", tag, rest)
	return sum, nil
}

// VolumeDirs lists the host directories (relative to home) a variant mounts.
func VolumeDirs(s ServerSpec) []string {
	var out []string
	for _, host := range sortedKeys(s.Volumes) {
		if rel, ok := HostRel(host); ok {
			out = append(out, rel)
		}
	}
	return out
}

// UnifiedDiff is a small line diff of two unit texts (changed lines only), enough to show
// what a variant changes. Lines are matched by a longest-common-subsequence pass.
func UnifiedDiff(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	// trim the common head and tail, then LCS on the small middle
	head := 0
	for head < len(x) && head < len(y) && x[head] == y[head] {
		head++
	}
	tail := 0
	for tail < len(x)-head && tail < len(y)-head && x[len(x)-1-tail] == y[len(y)-1-tail] {
		tail++
	}
	mx, my := x[head:len(x)-tail], y[head:len(y)-tail]
	lcs := make([][]int, len(mx)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(my)+1)
	}
	for i := len(mx) - 1; i >= 0; i-- {
		for j := len(my) - 1; j >= 0; j-- {
			if mx[i] == my[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var sb strings.Builder
	i, j := 0, 0
	for i < len(mx) || j < len(my) {
		switch {
		case i < len(mx) && j < len(my) && mx[i] == my[j]:
			i++
			j++
		case j < len(my) && (i == len(mx) || lcs[i][j+1] >= lcs[i+1][j]):
			fmt.Fprintf(&sb, "+%d: %s\n", head+j+1, my[j])
			j++
		default:
			fmt.Fprintf(&sb, "-%d: %s\n", head+i+1, mx[i])
			i++
		}
	}
	return sb.String()
}

// StampRFC3339 gives a machine time "YYYY-MM-DD HH:MM:SS" its zone ("+HH:MM") as RFC 3339.
func StampRFC3339(stamp, zone string) string { return stamp[:10] + "T" + stamp[11:] + zone }

// StampFromRFC3339 turns an RFC 3339 time back into the machine's own "YYYY-MM-DD HH:MM:SS",
// in the zone the time carries.
func StampFromRFC3339(s string) (string, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return "", err
	}
	return t.Format("2006-01-02 15:04:05"), nil
}

// StampAdd returns the machine time d later.
func StampAdd(stamp string, d time.Duration) (string, error) {
	t, err := time.Parse("2006-01-02 15:04:05", stamp)
	if err != nil {
		return "", err
	}
	return t.Add(d).Format("2006-01-02 15:04:05"), nil
}
