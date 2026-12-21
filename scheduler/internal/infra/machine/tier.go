package machine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Moving models: listing, copying, checking, renaming and removing. The shell machine does it
// with find, cp, cat, tee, sha256sum, mv and rm at the lowest CPU and IO priority; every path is
// one quoted word. A copy or a check can run for hours, so they have a long limit and are
// tried once: a failed copy is repeated by the caller, which starts from a clean temporary
// name.

// tierLong is the longest a copy or a check may run on the machine.
const tierLong = 12 * time.Hour

// tierListLimit is the longest a listing may run.
const tierListLimit = 10 * time.Minute

// tierSmallFile is the largest file ReadFile and WriteLarge handle (a manifest): 16 MiB.
const tierSmallFile = domain.TierMaxManifest

// fieldSep separates the fields of a listing record; a name with it or another control
// character is left out.
const fieldSep = "\x1f"

func tierPaths(paths ...string) error {
	for _, p := range paths {
		if !domain.ValidDiskPath(p) {
			return fmt.Errorf("%w (bad path)", domain.ErrMachine)
		}
	}
	return nil
}

func tierRels(rels ...string) error {
	for _, rel := range rels {
		if !domain.ValidTierRel(rel) {
			return fmt.Errorf("%w (bad path)", domain.ErrMachine)
		}
	}
	return nil
}

// filesScript lists the files and links under root, hidden entries pruned: modification time,
// size, type, path and link target, separated by fieldSep, NUL-ended.
func filesScript(root string) string {
	return fmt.Sprintf("nice -n 19 ionice -c3 bash -s <<'%s'\nset -u\nr=%s\nif [ ! -d \"$r\" ]; then exit 3; fi\n"+
		"find \"$r\" -mindepth 1 -name '.*' -prune -o \\( -type f -o -type l \\) -printf '%%T@\\037%%s\\037%%y\\037%%P\\037%%l\\0'\nexit 0\n%s\n",
		scanEnd, quote(root), scanEnd)
}

// parseFiles reads what filesScript prints.
func parseFiles(out []byte) ([]domain.TierFile, error) {
	files := []domain.TierFile{}
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		f := strings.SplitN(string(rec), fieldSep, 5)
		if len(f) != 5 {
			return nil, fmt.Errorf("%w (unexpected listing)", domain.ErrMachine)
		}
		mt, ok := unixTime(f[0])
		n, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || !ok || n < 0 {
			return nil, fmt.Errorf("%w (unexpected listing)", domain.ErrMachine)
		}
		if !domain.ValidTierRel(f[3]) {
			continue
		}
		tf := domain.TierFile{Rel: f[3], Size: n, Mtime: mt}
		if f[2] == "l" {
			tf.Link, tf.Size = f[4], 0
		}
		files = append(files, tf)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	return files, nil
}

// Files lists the files under root.
func (m *Shell) Files(ctx context.Context, root string) ([]domain.TierFile, error) {
	if err := tierPaths(root); err != nil {
		return nil, err
	}
	out, err := m.try(ctx, filesScript(root), tierListLimit, 1)
	if err != nil {
		return nil, err
	}
	return parseFiles([]byte(out))
}

// copyScript copies each file of the request to its temporary name. The directories that are to
// be no-copy-on-write are made and marked first (the attribute must be on a directory before
// data is written into it; a file system that does not have it is skipped quietly). With
// hash, the source is read once: it goes through tee into the copy and into sha256sum, and
// the sum is printed.
func copyScript(req domain.CopyRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "set -eu; set -o pipefail; s=%s; d=%s\n", quote(req.SrcRoot), quote(req.DstRoot))
	b.WriteString(`nc() { mkdir -p -- "$d/$1"; chattr +C -- "$d/$1" 2>/dev/null || true; }` + "\n")
	hash := "0"
	if req.Hash {
		hash = "1"
	}
	b.WriteString(`f() { src="$s/$1"; tmp="$d/$1` + domain.TierSuffixTmp + `"; mkdir -p -- "$(dirname -- "$tmp")"; rm -f -- "$tmp"
  if [ -L "$src" ]; then nice -n 19 ionice -c2 -n7 cp -a -- "$src" "$tmp"; [ ` + hash + ` = 1 ] && printf '%s\tL\t%s\0' "$1" "$(readlink -- "$src")"; return 0; fi
  if [ ` + hash + ` = 1 ]; then h=$(nice -n 19 ionice -c2 -n7 cat -- "$src" | tee -- "$tmp" | sha256sum); touch -r "$src" -- "$tmp"; chmod --reference="$src" -- "$tmp"
    printf '%s\t%s\t%s\0' "$1" "$(stat -c %s -- "$src")" "${h%% *}"
  else nice -n 19 ionice -c2 -n7 cp -a -- "$src" "$tmp"; fi; }` + "\n")
	for _, d := range req.Dirs {
		b.WriteString(`mkdir -p -- "$d"/` + quote(d) + "\n")
	}
	for _, d := range req.NoCow {
		b.WriteString("nc " + quote(d) + "\n")
	}
	for _, r := range req.Rels {
		b.WriteString("f " + quote(r) + "\n")
	}
	return b.String()
}

// parseSums reads records "<path>\t<size>\t<sha256>" and "<path>\tL\t<target>".
func parseSums(out string) ([]domain.TierSum, error) {
	var sums []domain.TierSum
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		f := strings.SplitN(rec, "\t", 3)
		if len(f) != 3 {
			return nil, fmt.Errorf("%w (unexpected sums)", domain.ErrMachine)
		}
		if f[1] == "L" {
			sums = append(sums, domain.TierSum{Rel: f[0], Link: f[2]})
			continue
		}
		n, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || n < 0 || len(f[2]) != 64 {
			return nil, fmt.Errorf("%w (unexpected sums)", domain.ErrMachine)
		}
		sums = append(sums, domain.TierSum{Rel: f[0], Size: n, SHA256: f[2]})
	}
	return sums, nil
}

// Copy copies the files of the request to their temporary names.
func (m *Shell) Copy(ctx context.Context, req domain.CopyRequest) ([]domain.TierSum, error) {
	if err := tierPaths(req.SrcRoot, req.DstRoot); err != nil {
		return nil, err
	}
	if err := tierRels(req.Rels...); err != nil {
		return nil, err
	}
	if err := tierRels(append(append([]string{}, req.NoCow...), req.Dirs...)...); err != nil {
		return nil, err
	}
	out, err := m.try(ctx, copyScript(req), tierLong, 1)
	if err != nil || !req.Hash {
		return nil, err
	}
	return parseSums(out)
}

// sumsScript prints the record of each file. A file that cannot be read fails the script.
func sumsScript(root string, rels []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "set -eu; set -o pipefail; r=%s\n", quote(root))
	b.WriteString(`s() { p="$r/$1"
  if [ -L "$p" ]; then printf '%s\tL\t%s\0' "$1" "$(readlink -- "$p")"
  else h=$(nice -n 19 ionice -c2 -n7 sha256sum -- "$p") || exit 1; printf '%s\t%s\t%s\0' "$1" "$(stat -c %s -- "$p")" "${h%% *}"; fi; }` + "\n")
	for _, r := range rels {
		b.WriteString("s " + quote(r) + "\n")
	}
	return b.String()
}

// Sums reads the files and returns their sizes and sha256.
func (m *Shell) Sums(ctx context.Context, root string, rels []string) ([]domain.TierSum, error) {
	if err := tierPaths(root); err != nil {
		return nil, err
	}
	if err := tierRels(rels...); err != nil {
		return nil, err
	}
	out, err := m.try(ctx, sumsScript(root, rels), tierLong, 1)
	if err != nil {
		return nil, err
	}
	return parseSums(out)
}

// sumsWatchedScript is sumsScript that keeps "<bytes of the files done> <pid of the sha256sum
// reading the current one>" in mark, so that SumsRead can tell how far it has read.
func sumsWatchedScript(root string, rels []string, mark string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "set -eu; set -o pipefail; r=%s; k=%s; d=0; o=\"$k.out\"\n", quote(root), quote(mark))
	b.WriteString(`trap 'rm -f -- "$k" "$o"' EXIT` + "\n")
	b.WriteString(`s() { p="$r/$1"
  if [ -L "$p" ]; then printf '%s\tL\t%s\0' "$1" "$(readlink -- "$p")"; return 0; fi
  z=$(stat -c %s -- "$p"); nice -n 19 ionice -c2 -n7 sha256sum -- "$p" >"$o" & c=$!; printf '%s %s\n' "$d" "$c" >"$k"
  wait "$c" || exit 1; h=$(cat -- "$o"); d=$((d+z)); printf '%s %s\n' "$d" 0 >"$k"; printf '%s\t%s\t%s\0' "$1" "$z" "${h%% *}"; }` + "\n")
	for _, r := range rels {
		b.WriteString("s " + quote(r) + "\n")
	}
	return b.String()
}

// SumsWatched is Sums that keeps its progress in mark (a hidden file) for SumsRead.
func (m *Shell) SumsWatched(ctx context.Context, root string, rels []string, mark string) ([]domain.TierSum, error) {
	if err := tierPaths(root, mark); err != nil {
		return nil, err
	}
	if err := tierRels(rels...); err != nil {
		return nil, err
	}
	out, err := m.try(ctx, sumsWatchedScript(root, rels, mark), tierLong, 1)
	if err != nil {
		return nil, err
	}
	return parseSums(out)
}

// sumsReadScript prints the bytes a SumsWatched has read: those of the files done and what the
// sha256sum of the current file has read (its rchar).
func sumsReadScript(mark string) string {
	return `d=0; c=0; read -r d c < ` + quote(mark) + ` 2>/dev/null || true; n=0
if [ "${c:-0}" != 0 ] && [ -r "/proc/$c/io" ]; then n=$(sed -n 's/^rchar: //p' "/proc/$c/io" 2>/dev/null || echo 0); fi
echo $(( ${d:-0} + ${n:-0} ))`
}

// SumsRead is how many bytes the SumsWatched that keeps mark has read so far.
func (m *Shell) SumsRead(ctx context.Context, mark string) (int64, error) {
	if err := tierPaths(mark); err != nil {
		return 0, err
	}
	out, err := m.run(ctx, sumsReadScript(mark), 0)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w (unexpected size)", domain.ErrMachine)
	}
	return n, nil
}

// TmpBytes is the number of bytes of the temporary copies under root now.
func (m *Shell) TmpBytes(ctx context.Context, root string, rels []string) (int64, error) {
	if err := tierPaths(root); err != nil {
		return 0, err
	}
	if err := tierRels(rels...); err != nil {
		return 0, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "r=%s; t=0\n", quote(root))
	for _, r := range rels {
		b.WriteString(`s=$(stat -c %s -- "$r"/` + quote(r+domain.TierSuffixTmp) + ` 2>/dev/null) && t=$((t+s))` + "\n")
	}
	b.WriteString("echo $t\n")
	out, err := m.run(ctx, b.String(), 0)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w (unexpected size)", domain.ErrMachine)
	}
	return n, nil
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
	if err := tierRels(rel); err != nil {
		return err
	}
	_, err := m.try(ctx, removeScript(root, rel), tierLong, 1)
	return err
}

// ReadFile reads a small file; ok is false when it is not there.
func (m *Shell) ReadFile(ctx context.Context, p string) ([]byte, bool, error) {
	if err := tierPaths(p); err != nil {
		return nil, false, err
	}
	out, err := m.run(ctx, `p=`+quote(p)+`; if [ -f "$p" ]; then echo present; head -c `+strconv.Itoa(tierSmallFile+1)+` -- "$p"; else echo absent; fi`, 0)
	if err != nil {
		return nil, false, err
	}
	head, body, _ := strings.Cut(out, "\n")
	switch {
	case head == "absent":
		return nil, false, nil
	case head != "present":
		return nil, false, fmt.Errorf("%w (unexpected file)", domain.ErrMachine)
	case len(body) > tierSmallFile:
		return nil, false, fmt.Errorf("%w (file over 16 MiB)", domain.ErrMachine)
	}
	return []byte(body), true, nil
}

// WriteLarge writes a file of up to 16 MiB atomically: the data goes by standard input, a
// temporary name, then a rename.
func (m *Shell) WriteLarge(ctx context.Context, p string, data []byte) error {
	if err := tierPaths(p); err != nil {
		return err
	}
	if len(data) > tierSmallFile {
		return fmt.Errorf("%w (file over 16 MiB)", domain.ErrMachine)
	}
	tmp := p + domain.TierSuffixTmp
	_, err := m.tryIn(ctx, `set -e; cat > `+quote(tmp)+`; mv -T -- `+quote(tmp)+` `+quote(p), data, 5*time.Minute, 1)
	return err
}

// NoCowDirs says which directories have the no-copy-on-write attribute (lsattr; a machine
// without it, or a file system that does not know it, reports none).
func (m *Shell) NoCowDirs(ctx context.Context, root string, dirs []string) ([]string, error) {
	if err := tierPaths(root); err != nil {
		return nil, err
	}
	if err := tierRels(dirs...); err != nil {
		return nil, err
	}
	if len(dirs) == 0 {
		return nil, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "r=%s\n", quote(root))
	for _, d := range dirs {
		b.WriteString(`a=$(lsattr -d -- "$r"/` + quote(d) + ` 2>/dev/null | cut -d' ' -f1) || true; case "$a" in *C*) printf '%s\0' ` + quote(d) + `;; esac` + "\n")
	}
	b.WriteString("exit 0\n")
	out, err := m.run(ctx, b.String(), 0)
	if err != nil {
		return nil, err
	}
	var got []string
	for _, rec := range strings.Split(out, "\x00") {
		if rec != "" {
			got = append(got, rec)
		}
	}
	return got, nil
}

// Mount runs argv as it stands, with a limit of domain.TierMountLimit.
func (m *Shell) Mount(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w (no mount command)", domain.ErrMachine)
	}
	for _, w := range argv {
		if w == "" || strings.ContainsRune(w, 0) {
			return fmt.Errorf("%w (bad mount command)", domain.ErrMachine)
		}
	}
	_, err := m.try(ctx, "exec timeout -k 5 "+strconv.Itoa(int(domain.TierMountLimit.Seconds()))+" "+quoteAll(argv)+" </dev/null >/dev/null 2>&1", domain.TierMountLimit+15*time.Second, 1)
	return err
}

// RunCommand runs argv as it stands. The command is the shell's only word (exec), so the
// machine's group kill when the limit passes or ctx ends reaches it and what it started.
func (m *Shell) RunCommand(ctx context.Context, argv []string, limit time.Duration) error {
	if len(argv) == 0 || limit <= 0 {
		return fmt.Errorf("%w (bad command)", domain.ErrMachine)
	}
	for _, w := range argv {
		if w == "" || strings.ContainsRune(w, 0) {
			return fmt.Errorf("%w (bad command)", domain.ErrMachine)
		}
	}
	_, err := m.try(ctx, "exec "+quoteAll(argv)+" </dev/null >/dev/null 2>&1", limit, 1)
	return err
}

// DirBytes is the number of bytes of the files under p, 0 when it is not there.
func (m *Shell) DirBytes(ctx context.Context, p string) (int64, error) {
	if err := tierPaths(p); err != nil {
		return 0, err
	}
	out, err := m.run(ctx, `p=`+quote(p)+`; if [ -e "$p" ]; then find "$p" -type f -printf '%s\n' 2>/dev/null | awk '{s+=$1} END{print s+0}'; else echo 0; fi`, 0)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, nil
	}
	return n, nil
}

// ---- the fake machine: the same operations on this host's files ----
//
// Files in the fake's directory steer it (a test writes them): fail.copy (a copy fails),
// corrupt.copy (a copy changes one byte of what it wrote, after the sum of the source was made),
// fail.remove (a removal fails), hold.copy (a copy waits, after it has written what it copies,
// until the file is gone), mount.ok (a mount command makes the volumes of disk_free.json that are
// not mounted mounted). The file "nocow" has the directories that have the no-copy-on-write
// attribute, one absolute path to a line (a copy adds the ones it was asked to prepare). The
// file "tier" has one line for each operation that ran: "copy <src> <dst>", "sums <root> <n>",
// "rename <from> <to>", "remove <root> <rel>", "nocow <dir>", "mount <argv>".

func (m *Fake) flag(name string) bool {
	_, err := os.Stat(m.path(name))
	return err == nil
}

// Files lists the files under root, as the shell does.
func (m *Fake) Files(_ context.Context, root string) ([]domain.TierFile, error) {
	if err := tierPaths(root); err != nil {
		return nil, err
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", domain.ErrMachine, root)
	}
	files := []domain.TierFile{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if !domain.ValidTierRel(rel) {
			return nil
		}
		f := domain.TierFile{Rel: rel, Size: info.Size(), Mtime: info.ModTime()}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			l, lerr := os.Readlink(p)
			if lerr != nil {
				return nil
			}
			f.Link, f.Size = l, 0
		case !info.Mode().IsRegular():
			return nil
		}
		files = append(files, f)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	return files, nil
}

// Copy copies the files of the request to their temporary names.
func (m *Fake) Copy(ctx context.Context, req domain.CopyRequest) ([]domain.TierSum, error) {
	if err := tierPaths(req.SrcRoot, req.DstRoot); err != nil {
		return nil, err
	}
	if err := tierRels(req.Rels...); err != nil {
		return nil, err
	}
	if err := tierRels(append(append([]string{}, req.NoCow...), req.Dirs...)...); err != nil {
		return nil, err
	}
	for _, d := range req.Dirs {
		if err := os.MkdirAll(filepath.Join(req.DstRoot, d), 0o755); err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
	}
	for _, d := range req.NoCow {
		dir := filepath.Join(req.DstRoot, d)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		m.appendLine("nocow", dir)
		m.appendLine("tier", "nocow "+dir)
	}
	for _, rel := range req.Rels {
		m.appendLine("tier", "copy "+filepath.Join(req.SrcRoot, rel)+" "+filepath.Join(req.DstRoot, rel)+domain.TierSuffixTmp)
	}
	if m.flag("fail.copy") {
		return nil, fmt.Errorf("%w: the copy failed", domain.ErrMachine)
	}
	var sums []domain.TierSum
	var first string
	for _, rel := range req.Rels {
		src, tmp := filepath.Join(req.SrcRoot, rel), filepath.Join(req.DstRoot, rel)+domain.TierSuffixTmp
		if err := os.MkdirAll(filepath.Dir(tmp), 0o755); err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		_ = os.Remove(tmp)
		info, err := os.Lstat(src)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			l, err := os.Readlink(src)
			if err == nil {
				err = os.Symlink(l, tmp)
			}
			if err != nil {
				return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
			}
			if req.Hash {
				sums = append(sums, domain.TierSum{Rel: rel, Link: l})
			}
			continue
		}
		b, err := os.ReadFile(src)
		if err == nil {
			err = os.WriteFile(tmp, b, info.Mode().Perm())
		}
		if err == nil {
			err = os.Chtimes(tmp, info.ModTime(), info.ModTime())
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		if req.Hash {
			sums = append(sums, domain.TierSum{Rel: rel, Size: int64(len(b)), SHA256: fmt.Sprintf("%x", sha256.Sum256(b))})
		}
		if first == "" && len(b) > 0 {
			first = tmp
		}
	}
	for m.flag("hold.copy") {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if m.flag("corrupt.copy") && first != "" {
		if b, e := os.ReadFile(first); e == nil && len(b) > 0 {
			b[0] ^= 0xff
			_ = os.WriteFile(first, b, 0o644)
		}
	}
	return sums, nil
}

// Sums reads the files, as the shell does.
func (m *Fake) Sums(_ context.Context, root string, rels []string) ([]domain.TierSum, error) {
	if err := tierPaths(root); err != nil {
		return nil, err
	}
	if err := tierRels(rels...); err != nil {
		return nil, err
	}
	m.appendLine("tier", fmt.Sprintf("sums %s %d", root, len(rels)))
	var sums []domain.TierSum
	for _, rel := range rels {
		p := filepath.Join(root, rel)
		st, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			l, err := os.Readlink(p)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
			}
			sums = append(sums, domain.TierSum{Rel: rel, Link: l})
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
		sums = append(sums, domain.TierSum{Rel: rel, Size: n, SHA256: fmt.Sprintf("%x", h.Sum(nil))})
	}
	return sums, nil
}

// SumsWatched is Sums that keeps the bytes it has read in mark. With hold.sums it waits, having
// read nothing, until the file is gone or ctx ends (a check that stalls).
func (m *Fake) SumsWatched(ctx context.Context, root string, rels []string, mark string) ([]domain.TierSum, error) {
	if err := tierPaths(mark); err != nil {
		return nil, err
	}
	_ = os.WriteFile(mark, []byte("0"), 0o644)
	defer func() { _ = os.Remove(mark) }()
	for m.flag("hold.sums") {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	sums, err := m.Sums(ctx, root, rels)
	if err == nil {
		var n int64
		for _, s := range sums {
			n += s.Size
		}
		_ = os.WriteFile(mark, []byte(strconv.FormatInt(n, 10)), 0o644)
	}
	return sums, err
}

// SumsRead is the bytes the SumsWatched keeping mark has read (0 when it is not running).
func (m *Fake) SumsRead(_ context.Context, mark string) (int64, error) {
	b, err := os.ReadFile(mark)
	if err != nil {
		return 0, nil
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n, nil
}

// TmpBytes is the number of bytes of the temporary copies under root now.
func (m *Fake) TmpBytes(_ context.Context, root string, rels []string) (int64, error) {
	if err := tierPaths(root); err != nil {
		return 0, err
	}
	if err := tierRels(rels...); err != nil {
		return 0, err
	}
	var n int64
	for _, rel := range rels {
		if st, err := os.Lstat(filepath.Join(root, rel) + domain.TierSuffixTmp); err == nil {
			n += st.Size()
		}
	}
	return n, nil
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
	if err := tierRels(rel); err != nil {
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

// ReadFile reads a small file.
func (m *Fake) ReadFile(_ context.Context, p string) ([]byte, bool, error) {
	if err := tierPaths(p); err != nil {
		return nil, false, err
	}
	b, err := os.ReadFile(p)
	switch {
	case os.IsNotExist(err):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("%w (unexpected file)", domain.ErrMachine)
	case len(b) > tierSmallFile:
		return nil, false, fmt.Errorf("%w (file over 16 MiB)", domain.ErrMachine)
	}
	return b, true, nil
}

// WriteLarge writes a file atomically.
func (m *Fake) WriteLarge(_ context.Context, p string, data []byte) error {
	if err := tierPaths(p); err != nil {
		return err
	}
	if len(data) > tierSmallFile {
		return fmt.Errorf("%w (file over 16 MiB)", domain.ErrMachine)
	}
	tmp := p + domain.TierSuffixTmp
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	if err := os.Rename(tmp, p); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	return nil
}

// NoCowDirs answers from the file "nocow".
func (m *Fake) NoCowDirs(_ context.Context, root string, dirs []string) ([]string, error) {
	if err := tierPaths(root); err != nil {
		return nil, err
	}
	if err := tierRels(dirs...); err != nil {
		return nil, err
	}
	b, _ := os.ReadFile(m.path("nocow"))
	set := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			set[l] = true
		}
	}
	var got []string
	for _, d := range dirs {
		if set[filepath.Join(root, d)] {
			got = append(got, d)
		}
	}
	return got, nil
}

// RunCommand logs "run <argv>" with the limit. With the file hold.run it waits until ctx ends
// (a test then cancels it); with fail.run it fails; with run.copy it makes the copy a peer
// command would: the first word is "cp" and the last two are a source and a destination root,
// of which the files in the --files-from list (the word after "cp") are copied.
func (m *Fake) RunCommand(ctx context.Context, argv []string, limit time.Duration) error {
	if len(argv) == 0 || limit <= 0 {
		return fmt.Errorf("%w (bad command)", domain.ErrMachine)
	}
	m.appendLine("tier", "run "+limit.String()+" "+strings.Join(argv, " "))
	for m.flag("hold.run") {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	if m.flag("fail.run") {
		return fmt.Errorf("%w: the command failed", domain.ErrMachine)
	}
	if argv[0] != "fakecopy" || len(argv) != 4 {
		return nil
	}
	// fakecopy <files_from> <src_root> <dst_root>
	list, err := os.ReadFile(argv[1])
	if err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	for _, rel := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		if rel == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(argv[2], rel))
		if err == nil {
			err = os.MkdirAll(filepath.Dir(filepath.Join(argv[3], rel)), 0o755)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(argv[3], rel), b, 0o644)
		}
		if err != nil {
			return fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
	}
	if m.flag("corrupt.run") {
		_ = filepath.WalkDir(argv[3], func(p string, d os.DirEntry, err error) error {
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

// DirBytes is the number of bytes of the files under p.
func (m *Fake) DirBytes(_ context.Context, p string) (int64, error) {
	if err := tierPaths(p); err != nil {
		return 0, err
	}
	if _, err := os.Lstat(p); err != nil {
		return 0, nil
	}
	return dirBytes(p)
}

// Mount logs the command; with mount.ok it mounts the volumes that disk_free.json lists as not mounted.
func (m *Fake) Mount(_ context.Context, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w (no mount command)", domain.ErrMachine)
	}
	m.appendLine("tier", "mount "+strings.Join(argv, " "))
	if !m.flag("mount.ok") {
		return fmt.Errorf("%w: the mount command failed", domain.ErrMachine)
	}
	var table map[string]map[string]any
	if err := m.readJSON("disk_free.json", &table); err != nil {
		return err
	}
	if table == nil {
		return nil
	}
	for _, e := range table {
		delete(e, "not_mounted")
	}
	b, _ := json.Marshal(table)
	return os.WriteFile(m.path("disk_free.json"), b, 0o600)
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
