package machine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"nexus/internal/domain"
)

// Moving models: listing, copying, checking, renaming and removing. The shell machine does it
// with find, du, cp, sha256sum, mv and rm at the lowest CPU and IO priority; every path is
// one quoted word. A copy or a check can run for hours, so they have a long limit and are
// tried once: a failed copy is repeated by the caller, which starts from a clean temporary
// name.

// tierLong is the longest a copy or a check may run on the machine.
const tierLong = 12 * time.Hour

// tierListLimit is the longest a listing may run.
const tierListLimit = 10 * time.Minute

func tierPaths(paths ...string) error {
	for _, p := range paths {
		if !domain.ValidDiskPath(p) {
			return fmt.Errorf("%w (bad path)", domain.ErrMachine)
		}
	}
	return nil
}

func tierRel(rel string) error {
	if !domain.ValidTierRel(rel) {
		return fmt.Errorf("%w (bad path)", domain.ErrMachine)
	}
	return nil
}

// unitsScript lists the entries down to depth: depth, type, modification time, size and the
// path (NUL-ended records), then "@@du" and the sizes of the directories (du's records).
func unitsScript(root string, depth int) string {
	return fmt.Sprintf("nice -n 19 ionice -c3 bash -s <<'%s'\nset -u\nr=%s\nif [ ! -d \"$r\" ]; then exit 3; fi\n"+
		"find \"$r\" -mindepth 1 -maxdepth %d -printf '%%d\\t%%y\\t%%T@\\t%%s\\t%%P\\0'\n"+
		"printf '@@du\\0'\ndu -b -0 --max-depth=%d -- \"$r\" 2>/dev/null\nexit 0\n%s\n",
		scanEnd, quote(root), depth, depth, scanEnd)
}

// unitRow is one entry of a listing before the units are chosen.
type unitRow struct {
	depth int
	dir   bool
	mtime time.Time
	size  int64
	rel   string
}

// pickUnits chooses the units among the entries: those at exactly depth, and the files
// above it. Directories take their size from dirSize. Entries with control characters in
// the name are left out.
func pickUnits(rows []unitRow, depth int, dirSize map[string]int64) []domain.TierEntry {
	out := []domain.TierEntry{}
	for _, r := range rows {
		if !domain.ValidTierRel(r.rel) || !(r.depth == depth || !r.dir) {
			continue
		}
		e := domain.TierEntry{Rel: r.rel, Dir: r.dir, Mtime: r.mtime, Bytes: r.size}
		if r.dir {
			e.Bytes = dirSize[r.rel]
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rel < out[j].Rel })
	return out
}

// parseUnits reads what unitsScript prints.
func parseUnits(out []byte, root string, depth int) ([]domain.TierEntry, error) {
	var rows []unitRow
	sizes := map[string]int64{}
	du := false
	for _, rec := range bytes.Split(out, []byte{0}) {
		s := string(rec)
		if s == "@@du" {
			du = true
			continue
		}
		if s == "" {
			continue
		}
		if du {
			size, name, ok := strings.Cut(s, "\t")
			n, err := strconv.ParseInt(size, 10, 64)
			rel, inside := relative(root, name)
			if ok && err == nil && inside && rel != "" && n >= 0 {
				sizes[rel] = n
			}
			continue
		}
		f := strings.SplitN(s, "\t", 5)
		if len(f) != 5 {
			return nil, fmt.Errorf("%w (unexpected listing)", domain.ErrMachine)
		}
		d, err1 := strconv.Atoi(f[0])
		mt, ok := unixTime(f[2])
		n, err2 := strconv.ParseInt(f[3], 10, 64)
		if err1 != nil || err2 != nil || !ok || n < 0 {
			return nil, fmt.Errorf("%w (unexpected listing)", domain.ErrMachine)
		}
		rows = append(rows, unitRow{depth: d, dir: f[1] == "d", mtime: mt, size: n, rel: f[4]})
	}
	return pickUnits(rows, depth, sizes), nil
}

// Units lists the units under root.
func (m *Shell) Units(ctx context.Context, root string, depth int) ([]domain.TierEntry, error) {
	if err := tierPaths(root); err != nil || depth < 1 || depth > domain.MaxTierUnitDepth {
		return nil, fmt.Errorf("%w (bad path)", domain.ErrMachine)
	}
	out, err := m.try(ctx, unitsScript(root, depth), tierListLimit, 1)
	if err != nil {
		return nil, err
	}
	return parseUnits([]byte(out), root, depth)
}

// copyScript copies src to tmp, which is made fresh.
func copyScript(src, tmp string) string {
	return "set -e; mkdir -p -- " + quote(path.Dir(tmp)) + "; rm -rf -- " + quote(tmp) +
		"; nice -n 19 ionice -c3 cp -a -- " + quote(src) + " " + quote(tmp)
}

// Copy copies srcRoot/rel to dstRoot/rel+TierSuffixTmp.
func (m *Shell) Copy(ctx context.Context, srcRoot, dstRoot, rel string) error {
	if err := tierPaths(srcRoot, dstRoot); err != nil {
		return err
	}
	if err := tierRel(rel); err != nil {
		return err
	}
	_, err := m.try(ctx, copyScript(path.Join(srcRoot, rel), path.Join(dstRoot, rel)+domain.TierSuffixTmp), tierLong, 1)
	return err
}

// manifestScript prints the records of Manifest. A file that cannot be read fails the script.
func manifestScript(p string) string {
	return `set -eu; set -o pipefail; p=` + quote(p) + `
rec() { h=$(nice -n 19 ionice -c3 sha256sum -- "$2") || exit 1; printf '%s\t%s\t%s\0' "$1" "$(stat -c %s -- "$2")" "${h%% *}"; }
if [ -L "$p" ]; then printf '.\tL\t%s\0' "$(readlink -- "$p")"
elif [ -f "$p" ]; then rec . "$p"
elif [ -d "$p" ]; then cd -- "$p"
  find . \( -type f -o -type l \) -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' f; do
    if [ -L "$f" ]; then printf '%s\tL\t%s\0' "${f#./}" "$(readlink -- "$f")"; else rec "${f#./}" "$f"; fi
  done
else exit 4; fi
`
}

// Manifest checks a unit.
func (m *Shell) Manifest(ctx context.Context, p string) (string, error) {
	if err := tierPaths(p); err != nil {
		return "", err
	}
	return m.try(ctx, manifestScript(p), tierLong, 1)
}

// renameScript renames from to to unless to exists.
func renameScript(from, to string) string {
	return `if [ -e ` + quote(to) + ` ] || [ -L ` + quote(to) + ` ]; then exit 17; fi; mv -T -- ` + quote(from) + ` ` + quote(to)
}

// Rename renames from to to; it fails when to exists.
func (m *Shell) Rename(ctx context.Context, from, to string) error {
	if err := tierPaths(from, to); err != nil {
		return err
	}
	_, err := m.run(ctx, renameScript(from, to), 0)
	return err
}

// removeScript deletes root/rel and the parent directories it leaves empty, below root.
func removeScript(root, rel string) string {
	return `set -e; r=` + quote(root) + `; d=` + quote(rel) + `; rm -rf -- "$r/$d"; ` +
		`d=$(dirname -- "$d"); while [ "$d" != . ]; do rmdir -- "$r/$d" 2>/dev/null || break; d=$(dirname -- "$d"); done; exit 0`
}

// Remove deletes root/rel and the parent directories it leaves empty.
func (m *Shell) Remove(ctx context.Context, root, rel string) error {
	if err := tierPaths(root); err != nil {
		return err
	}
	if err := tierRel(rel); err != nil {
		return err
	}
	_, err := m.try(ctx, removeScript(root, rel), tierLong, 1)
	return err
}

// Size is the number of bytes under p, 0 when it is not there.
func (m *Shell) Size(ctx context.Context, p string) (int64, error) {
	if err := tierPaths(p); err != nil {
		return 0, err
	}
	out, err := m.run(ctx, `if [ -e `+quote(p)+` ]; then du -sb -- `+quote(p)+` 2>/dev/null | cut -f1; else echo 0; fi`, 0)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w (unexpected du output)", domain.ErrMachine)
	}
	return n, nil
}

// ---- the fake machine: the same operations on this host's files ----
//
// Files in the fake's directory steer it (a test writes them): fail.copy (a copy fails),
// corrupt.copy (a copy changes one byte of what it wrote), fail.remove (a removal fails),
// hold.copy (a copy waits, after it has written what it copies, until the file is gone).
// The file "tier" has one line for each operation that ran: "copy <src> <dst>", "rename
// <from> <to>", "remove <root> <rel>".

func (m *Fake) flag(name string) bool {
	_, err := os.Stat(m.path(name))
	return err == nil
}

// Units lists the units under root, as the shell does.
func (m *Fake) Units(_ context.Context, root string, depth int) ([]domain.TierEntry, error) {
	if err := tierPaths(root); err != nil || depth < 1 || depth > domain.MaxTierUnitDepth {
		return nil, fmt.Errorf("%w (bad path)", domain.ErrMachine)
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", domain.ErrMachine, root)
	}
	var rows []unitRow
	sizes := map[string]int64{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		dep := strings.Count(rel, "/") + 1
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		row := unitRow{depth: dep, dir: d.IsDir(), mtime: info.ModTime(), size: info.Size(), rel: rel}
		if row.dir {
			n, _ := dirBytes(p)
			sizes[rel] = n
		}
		rows = append(rows, row)
		if d.IsDir() && dep >= depth {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	return pickUnits(rows, depth, sizes), nil
}

// dirBytes is the sum of the sizes of the regular files under p (a file's own size).
func dirBytes(p string) (int64, error) {
	var n int64
	err := filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, e := d.Info(); e == nil && info.Mode().IsRegular() {
			n += info.Size()
		}
		return nil
	})
	return n, err
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		case info.Mode()&os.ModeSymlink != 0:
			l, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(l, target)
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.WriteFile(target, b, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chtimes(target, info.ModTime(), info.ModTime())
		}
	})
}

// Copy copies srcRoot/rel to dstRoot/rel+TierSuffixTmp.
func (m *Fake) Copy(ctx context.Context, srcRoot, dstRoot, rel string) error {
	if err := tierPaths(srcRoot, dstRoot); err != nil {
		return err
	}
	if err := tierRel(rel); err != nil {
		return err
	}
	src, tmp := filepath.Join(srcRoot, rel), filepath.Join(dstRoot, rel)+domain.TierSuffixTmp
	m.appendLine("tier", "copy "+src+" "+tmp)
	if m.flag("fail.copy") {
		return fmt.Errorf("%w: the copy failed", domain.ErrMachine)
	}
	if err := os.MkdirAll(filepath.Dir(tmp), 0o755); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	if err := os.RemoveAll(tmp); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	if err := copyTree(src, tmp); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	for m.flag("hold.copy") {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if m.flag("corrupt.copy") {
		_ = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if b, e := os.ReadFile(p); e == nil && len(b) > 0 {
					b[0] ^= 0xff
					_ = os.WriteFile(p, b, 0o644)
					return filepath.SkipAll
				}
			}
			return nil
		})
	}
	return nil
}

// Manifest checks a unit, as the shell does.
func (m *Fake) Manifest(_ context.Context, p string) (string, error) {
	if err := tierPaths(p); err != nil {
		return "", err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return "", fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	var recs []string
	one := func(name, full string, info os.FileInfo) error {
		if info.Mode()&os.ModeSymlink != 0 {
			l, err := os.Readlink(full)
			if err != nil {
				return err
			}
			recs = append(recs, name+"\tL\t"+l)
			return nil
		}
		b, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		recs = append(recs, fmt.Sprintf("%s\t%d\t%x", name, info.Size(), sum))
		return nil
	}
	if !st.IsDir() {
		if err := one(".", p, st); err != nil {
			return "", fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
	} else {
		err := filepath.WalkDir(p, func(f string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(p, f)
			return one(rel, f, info)
		})
		if err != nil {
			return "", fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
	}
	sort.Strings(recs)
	return strings.Join(recs, "\x00") + "\x00", nil
}

// Rename renames from to to; it fails when to exists.
func (m *Fake) Rename(_ context.Context, from, to string) error {
	if err := tierPaths(from, to); err != nil {
		return err
	}
	m.appendLine("tier", "rename "+from+" "+to)
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("%w: %s exists", domain.ErrMachine, to)
	}
	if err := os.Rename(from, to); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	return nil
}

// Remove deletes root/rel and the parent directories it leaves empty.
func (m *Fake) Remove(_ context.Context, root, rel string) error {
	if err := tierPaths(root); err != nil {
		return err
	}
	if err := tierRel(rel); err != nil {
		return err
	}
	m.appendLine("tier", "remove "+root+" "+rel)
	if m.flag("fail.remove") {
		return fmt.Errorf("%w: the removal failed", domain.ErrMachine)
	}
	if err := os.RemoveAll(filepath.Join(root, rel)); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	for d := path.Dir(rel); d != "."; d = path.Dir(d) {
		if os.Remove(filepath.Join(root, d)) != nil {
			break
		}
	}
	return nil
}

// Size is the number of bytes under p, 0 when it is not there.
func (m *Fake) Size(_ context.Context, p string) (int64, error) {
	if err := tierPaths(p); err != nil {
		return 0, err
	}
	if _, err := os.Lstat(p); err != nil {
		return 0, nil
	}
	return dirBytes(p)
}
