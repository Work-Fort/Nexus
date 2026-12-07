package machine

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// quote makes s one word for bash: single quotes, with each quote inside as '\”. No
// byte of s is ever read as shell syntax.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func quoteAll(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = quote(p)
	}
	return strings.Join(q, " ")
}

// freeScript reads size, used and available bytes of the filesystem of each path. The
// answer is one marker line per path ("@@<index> ok" followed by the numbers, or
// "@@<index> nomount" when the path is not a mount point, "@@<index> err"): paths never appear in the output, so no path can confuse the parser.
func freeScript(paths []string) string {
	return `m() { if command -v findmnt >/dev/null 2>&1; then findmnt -n -o TARGET --mountpoint "$1" >/dev/null 2>&1; else mountpoint -q "$1" 2>/dev/null; fi; }; ` +
		`i=0; for p in ` + quoteAll(paths) + `; do ` +
		`if [ "$p" != / ] && ! m "$p"; then printf '@@%d nomount\n' "$i"; ` +
		`elif o=$(df -B1 --output=size,used,avail -- "$p" 2>/dev/null); then printf '@@%d ok\n' "$i"; printf '%s\n' "$o" | tail -n 1; ` +
		`else printf '@@%d err\n' "$i"; fi; i=$((i+1)); done`
}

// scanEnd closes the here-document of the scan script. The paths are quoted words inside
// it and cannot hold a newline (config validation), so none can end it early.
const scanEnd = "NEXUS_SCAN_END"

// scanScript measures each model root, with the lowest CPU and IO priority and a ceiling
// on its run time. Records end with NUL, so any file name is safe. The sections are
// @@du (sizes down to depth 2), @@dirs (the modification time of those directories),
// @@partials (every *.incomplete file) and @@cache (the size of each .cache directory).
func scanScript(roots []string, limit time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "nice -n 19 ionice -c3 timeout -k 10 %d bash -s <<'%s'\n", int(limit.Seconds()), scanEnd)
	b.WriteString("set -u\ni=0\nfor r in " + quoteAll(roots) + "; do\n")
	b.WriteString(`  printf '@@root %d\0' "$i"
  if [ -d "$r" ]; then
    printf '@@du\0'; du -b -0 --max-depth=2 -- "$r" 2>/dev/null
    printf '@@dirs\0'; find "$r" -mindepth 1 -maxdepth 2 -type d -printf '%T@\t%P\0' 2>/dev/null
    printf '@@partials\0'; find "$r" -type f -name '*.incomplete' -printf '%s\t%T@\t%P\0' 2>/dev/null
    printf '@@cache\0'; find "$r" -type d -name .cache -prune -exec du -b -s -0 -- {} + 2>/dev/null
  else
    printf '@@missing\0'
  fi
  i=$((i+1))
done
exit 0
`)
	b.WriteString(scanEnd + "\n")
	return b.String()
}

// Free reads the free space of the filesystem of each path.
func (m *Shell) Free(ctx context.Context, paths []string) ([]domain.VolumeFree, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	for _, p := range paths {
		if !domain.ValidDiskPath(p) {
			return nil, fmt.Errorf("%w (bad path)", domain.ErrMachine)
		}
	}
	out, err := m.run(ctx, freeScript(paths), 0)
	if err != nil {
		return nil, err
	}
	return parseFree(out, paths)
}

// parseFree reads what freeScript prints.
func parseFree(out string, paths []string) ([]domain.VolumeFree, error) {
	res := make([]domain.VolumeFree, len(paths))
	for i, p := range paths {
		res[i] = domain.VolumeFree{Path: p, Error: "not read"}
	}
	cur := -1
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "@@"):
			f := strings.Fields(line[2:])
			cur = -1
			if len(f) == 2 {
				if n, err := strconv.Atoi(f[0]); err == nil && n >= 0 && n < len(paths) {
					switch f[1] {
					case "ok":
						cur = n
					case "nomount":
						res[n].NotMounted, res[n].Error = true, ""
					default:
						res[n].Error = "unreadable"
					}
				}
			}
		case cur >= 0 && line != "":
			f := strings.Fields(line)
			if len(f) != 3 {
				return nil, fmt.Errorf("%w (unexpected df output)", domain.ErrMachine)
			}
			var v [3]int64
			for k := range v {
				n, err := strconv.ParseInt(f[k], 10, 64)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("%w (unexpected df output)", domain.ErrMachine)
				}
				v[k] = n
			}
			res[cur].SizeBytes, res[cur].UsedBytes, res[cur].FreeBytes, res[cur].Error = v[0], v[1], v[2], ""
			cur = -1
		}
	}
	return res, nil
}

// Scan measures the model roots. A scan that fails or runs out of time is an error, with
// no partial result.
func (m *Shell) Scan(ctx context.Context, roots []string) ([]domain.ModelRootScan, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	for _, p := range roots {
		if !domain.ValidDiskPath(p) {
			return nil, fmt.Errorf("%w (bad path)", domain.ErrMachine)
		}
	}
	out, err := m.try(ctx, scanScript(roots, domain.DiskScanTimeout), domain.DiskScanTimeout+30*time.Second, 1)
	if err != nil {
		return nil, err
	}
	return parseScan([]byte(out), roots)
}

// parseScan reads what scanScript prints.
func parseScan(out []byte, roots []string) ([]domain.ModelRootScan, error) {
	res := make([]domain.ModelRootScan, len(roots))
	type acc struct {
		sizes map[string]int64     // relative directory (depth 1 and 2) -> bytes
		mtime map[string]time.Time // relative directory -> modification time
		seen  bool
	}
	accs := make([]*acc, len(roots))
	for i, r := range roots {
		res[i] = domain.ModelRootScan{Path: r, Models: []domain.ModelScan{}, Error: "not scanned"}
		accs[i] = &acc{sizes: map[string]int64{}, mtime: map[string]time.Time{}}
	}
	cur, section := -1, ""
	partials := make([][]domain.PartialFile, len(roots))
	totals := make([]int64, len(roots))
	hasTotal := make([]bool, len(roots))
	for _, rec := range bytes.Split(out, []byte{0}) {
		s := string(rec)
		if strings.HasPrefix(s, "@@") {
			switch name, arg, _ := strings.Cut(s[2:], " "); name {
			case "root":
				n, err := strconv.Atoi(arg)
				if err != nil || n < 0 || n >= len(roots) {
					return nil, fmt.Errorf("%w (unexpected scan output)", domain.ErrMachine)
				}
				cur, section = n, ""
				accs[n].seen = true
			case "missing":
				if cur >= 0 {
					res[cur].Error = "not a directory"
					cur = -1
				}
			default:
				section = name
			}
			continue
		}
		if cur < 0 || s == "" {
			continue
		}
		a := accs[cur]
		first, rest, ok := strings.Cut(s, "\t")
		if !ok {
			continue
		}
		switch section {
		case "du":
			n, err := strconv.ParseInt(first, 10, 64)
			if err != nil || n < 0 {
				continue
			}
			rel, ok := relative(roots[cur], rest)
			switch {
			case !ok:
			case rel == "":
				totals[cur], hasTotal[cur] = n, true
			default:
				a.sizes[rel] = n
			}
		case "dirs":
			if t, ok := unixTime(first); ok {
				a.mtime[rest] = t
			}
		case "partials":
			size, err := strconv.ParseInt(first, 10, 64)
			mt, rest2, ok := strings.Cut(rest, "\t")
			t, tok := unixTime(mt)
			if err != nil || size < 0 || !ok || !tok {
				continue
			}
			partials[cur] = append(partials[cur], domain.PartialFile{Path: rest2, Bytes: size, Mtime: t})
		case "cache":
			n, err := strconv.ParseInt(first, 10, 64)
			if err == nil && n >= 0 {
				res[cur].Partials.CacheBytes += n
			}
		}
	}
	for i, a := range accs {
		if !a.seen {
			continue
		}
		if res[i].Error == "not a directory" {
			continue
		}
		if !hasTotal[i] {
			res[i].Error = "unreadable"
			continue
		}
		res[i].Error = ""
		res[i].TotalBytes = totals[i]
		models := map[string]*domain.ModelScan{}
		for rel, n := range a.sizes {
			if !strings.Contains(rel, "/") {
				ms := &domain.ModelScan{Name: rel, Bytes: n, Variants: []domain.VariantScan{}}
				if t, ok := a.mtime[rel]; ok {
					ms.Newest = &t
				}
				models[rel] = ms
			}
		}
		for rel, n := range a.sizes {
			model, variant, two := strings.Cut(rel, "/")
			if !two || strings.Contains(variant, "/") {
				continue
			}
			ms := models[model]
			if ms == nil {
				continue
			}
			v := domain.VariantScan{Name: variant, Bytes: n}
			if t, ok := a.mtime[rel]; ok {
				v.Newest = &t
			}
			ms.Variants = append(ms.Variants, v)
		}
		for _, ms := range models {
			sort.Slice(ms.Variants, func(x, y int) bool {
				if ms.Variants[x].Bytes != ms.Variants[y].Bytes {
					return ms.Variants[x].Bytes > ms.Variants[y].Bytes
				}
				return ms.Variants[x].Name < ms.Variants[y].Name
			})
			res[i].Models = append(res[i].Models, *ms)
		}
		sort.Slice(res[i].Models, func(x, y int) bool {
			if res[i].Models[x].Bytes != res[i].Models[y].Bytes {
				return res[i].Models[x].Bytes > res[i].Models[y].Bytes
			}
			return res[i].Models[x].Name < res[i].Models[y].Name
		})
		ps := partials[i]
		sort.Slice(ps, func(x, y int) bool {
			if ps[x].Bytes != ps[y].Bytes {
				return ps[x].Bytes > ps[y].Bytes
			}
			return ps[x].Path < ps[y].Path
		})
		res[i].Partials.Count = len(ps)
		for _, p := range ps {
			res[i].Partials.Bytes += p.Bytes
		}
		if len(ps) > domain.MaxPartialsShown {
			ps = ps[:domain.MaxPartialsShown]
		}
		res[i].Partials.Largest = append([]domain.PartialFile{}, ps...)
	}
	return res, nil
}

// relative returns p below root without the root, "" for the root itself.
func relative(root, p string) (string, bool) {
	if p == root {
		return "", true
	}
	rel, ok := strings.CutPrefix(p, strings.TrimRight(root, "/")+"/")
	if !ok || rel == "" {
		return "", false
	}
	return rel, true
}

// unixTime reads find's %T@ (seconds, with a fraction).
func unixTime(s string) (time.Time, bool) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return time.Time{}, false
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC(), true
}
