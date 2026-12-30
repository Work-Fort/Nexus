// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Real-btrfs proof that copying a pinned read-only snapshot in a snapshot
// group into a fresh subvolume outside the group with FICLONE (reflinks)
// keeps qgroups consistent and the accounting exact, and that the copy is
// faithful and fails closed. It gates the dedicated clone helper. Like the
// other quota tests it needs btrfs and CAP_SYS_ADMIN; it also needs root for
// the foreign owners.

const (
	proofUID = 4242
	proofGID = 4343
)

// treeCloner is the copy under test: a walk that never follows symlinks,
// reflinks regular files whole (holes stay holes), keeps owners, modes,
// hard links and xattrs (POSIX ACLs are xattrs), and refuses special files.
type treeCloner struct {
	// cloneFile reflinks src into dst; tests replace it to inject failures.
	cloneFile func(dstFd, srcFd int) error
}

var errSpecialFile = errors.New("unsupported special file")

func (c treeCloner) clone(ctx context.Context, src, dst string) error {
	cloneFile := c.cloneFile
	if cloneFile == nil {
		cloneFile = unix.IoctlFileClone
	}
	links := map[uint64]string{}
	return filepath.WalkDir(src, func(p string, _ fs.DirEntry, werr error) error {
		if err := c.cloneEntry(ctx, src, dst, p, werr, links, cloneFile); err != nil {
			return fmt.Errorf("clone %s: %w", p, err)
		}
		return nil
	})
}

func (c treeCloner) cloneEntry(ctx context.Context, src, dst, p string, werr error, links map[uint64]string, cloneFile func(int, int) error) error {
	{
		if werr != nil {
			return werr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return err
		}
		perm := uint32(st.Mode) & 0o7777
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if rel != "." {
				if err := unix.Mkdir(out, 0o700); err != nil {
					return err
				}
			}
			if err := unix.Chmod(out, perm); err != nil {
				return err
			}
		case unix.S_IFLNK:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.Symlink(target, out); err != nil {
				return err
			}
		case unix.S_IFREG:
			if st.Nlink > 1 {
				if first, ok := links[st.Ino]; ok {
					return os.Link(first, out)
				}
				links[st.Ino] = out
			}
			if err := cloneRegular(p, out, perm, cloneFile); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s: %w (mode %o)", rel, errSpecialFile, st.Mode&unix.S_IFMT)
		}
		if err := unix.Lchown(out, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
		if err := copyXattrs(p, out); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			// chown clears set-id bits; put the mode back.
			return unix.Chmod(out, perm)
		}
		return nil
	}
}

func cloneRegular(src, dst string, perm uint32, cloneFile func(int, int) error) error {
	in, err := unix.Open(src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(in)
	o, err := unix.Open(dst, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(o)
	if err := cloneFile(o, in); err != nil {
		return fmt.Errorf("reflink %s: %w", src, err)
	}
	return unix.Fchmod(o, perm)
}

func listXattrs(p string) ([]string, error) {
	sz, err := unix.Llistxattr(p, nil)
	if errors.Is(err, unix.ENOTSUP) { // no xattrs on this filesystem
		return nil, nil
	}
	if err != nil || sz == 0 {
		return nil, err
	}
	buf := make([]byte, sz)
	sz, err = unix.Llistxattr(p, buf)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range bytes.Split(buf[:sz], []byte{0}) {
		if len(n) > 0 {
			names = append(names, string(n))
		}
	}
	sort.Strings(names)
	return names, nil
}

func getXattr(p, name string) ([]byte, error) {
	sz, err := unix.Lgetxattr(p, name, nil)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, sz)
	sz, err = unix.Lgetxattr(p, name, buf)
	return buf[:sz], err
}

func copyXattrs(src, dst string) error {
	names, err := listXattrs(src)
	if err != nil {
		return err
	}
	for _, n := range names {
		v, err := getXattr(src, n)
		if err != nil {
			return err
		}
		if err := unix.Lsetxattr(dst, n, v, 0); err != nil {
			return fmt.Errorf("set xattr %s on %s: %w", n, dst, err)
		}
	}
	return nil
}

// posixACL encodes an access ACL granting user proofUID read access.
func posixACL() []byte {
	var b bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&b, le, uint32(2)) // POSIX_ACL_XATTR_VERSION
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 6, ^uint32(0)}, // USER_OBJ rw-
		{0x02, 4, proofUID},   // USER proofUID r--
		{0x04, 4, ^uint32(0)}, // GROUP_OBJ r--
		{0x10, 4, ^uint32(0)}, // MASK r--
		{0x20, 0, ^uint32(0)}, // OTHER ---
	} {
		_ = binary.Write(&b, le, e.tag)
		_ = binary.Write(&b, le, e.perm)
		_ = binary.Write(&b, le, e.id)
	}
	return b.Bytes()
}

const (
	sparseSize   = 16 << 20
	sparseOffset = 8 << 20
	denseSize    = 2 << 20
)

// populateProofTree fills dir with every kind of entry the copy must keep.
func populateProofTree(t *testing.T, dir string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dense := bytes.Repeat([]byte("nexus-ficlone-proof\n"), denseSize/20)
	must(os.WriteFile(filepath.Join(dir, "dense"), dense, 0o644))
	must(os.Link(filepath.Join(dir, "dense"), filepath.Join(dir, "dense-link")))

	f, err := os.OpenFile(filepath.Join(dir, "sparse"), os.O_CREATE|os.O_WRONLY, 0o600)
	must(err)
	must(f.Truncate(sparseSize))
	_, err = f.WriteAt(bytes.Repeat([]byte{0xa5}, 4096), sparseOffset)
	must(err)
	must(f.Close())

	private := filepath.Join(dir, "private")
	must(os.Mkdir(private, 0o700))
	must(os.WriteFile(filepath.Join(private, "secret"), []byte("foreign owner\n"), 0o600))
	must(os.Chown(filepath.Join(private, "secret"), proofUID, proofGID))
	must(os.Chown(private, proofUID, proofGID))
	must(os.Chmod(private, 0o700))

	// Symlinks are data: one dangling, one absolute out of the tree, one to
	// a directory. None may be followed.
	must(os.Symlink("/nonexistent/nexus-proof", filepath.Join(dir, "dangling")))
	must(os.Symlink("/etc", filepath.Join(dir, "abs-out")))
	must(os.Symlink("private", filepath.Join(dir, "dir-link")))
	must(unix.Lchown(filepath.Join(dir, "abs-out"), proofUID, proofGID))

	acl := filepath.Join(dir, "acl")
	must(os.WriteFile(acl, []byte("acl\n"), 0o640))
	must(unix.Setxattr(acl, "user.nexus.proof", []byte("value"), 0))
	must(unix.Setxattr(acl, "system.posix_acl_access", posixACL(), 0))
}

// compareTrees checks dst is a faithful copy of src.
func compareTrees(t *testing.T, src, dst string) {
	t.Helper()
	dstInodes := map[uint64]string{}
	srcInodes := map[uint64]string{}
	err := filepath.WalkDir(src, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		q := filepath.Join(dst, rel)
		var a, b unix.Stat_t
		if err := unix.Lstat(p, &a); err != nil {
			return err
		}
		if err := unix.Lstat(q, &b); err != nil {
			return fmt.Errorf("%s missing in copy: %w", rel, err)
		}
		if a.Mode != b.Mode || a.Uid != b.Uid || a.Gid != b.Gid {
			return fmt.Errorf("%s: mode/owner %o %d:%d, copy %o %d:%d", rel, a.Mode, a.Uid, a.Gid, b.Mode, b.Uid, b.Gid)
		}
		switch a.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			x, _ := os.Readlink(p)
			y, _ := os.Readlink(q)
			if x != y {
				return fmt.Errorf("%s: link %q, copy %q", rel, x, y)
			}
		case unix.S_IFREG:
			if a.Size != b.Size {
				return fmt.Errorf("%s: size %d, copy %d", rel, a.Size, b.Size)
			}
			x, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			y, err := os.ReadFile(q)
			if err != nil {
				return err
			}
			if !bytes.Equal(x, y) {
				return fmt.Errorf("%s: contents differ", rel)
			}
			if b.Blocks*512 > a.Blocks*512+4096 {
				return fmt.Errorf("%s: copy allocates %d bytes, source %d (holes filled)", rel, b.Blocks*512, a.Blocks*512)
			}
			if first, ok := srcInodes[a.Ino]; ok {
				if dstInodes[b.Ino] != first {
					return fmt.Errorf("%s: hard link to %s not kept", rel, first)
				}
			} else {
				srcInodes[a.Ino] = rel
				dstInodes[b.Ino] = rel
			}
		}
		xa, err := listXattrs(p)
		if err != nil {
			return fmt.Errorf("%s: list xattrs: %w", rel, err)
		}
		xb, err := listXattrs(q)
		if err != nil {
			return fmt.Errorf("%s: list copy xattrs: %w", rel, err)
		}
		if strings.Join(xa, ",") != strings.Join(xb, ",") {
			return fmt.Errorf("%s: xattrs %q, copy %q", rel, xa, xb)
		}
		for _, n := range xa {
			va, _ := getXattr(p, n)
			vb, _ := getXattr(q, n)
			if !bytes.Equal(va, vb) {
				return fmt.Errorf("%s: xattr %s differs", rel, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var sp unix.Stat_t
	if err := unix.Lstat(filepath.Join(src, "sparse"), &sp); errors.Is(err, unix.ENOENT) {
		return // not a proof tree
	}
	if err := unix.Lstat(filepath.Join(dst, "sparse"), &sp); err != nil {
		t.Fatal(err)
	}
	if sp.Blocks*512 >= sparseSize {
		t.Fatalf("sparse copy allocates %d bytes of %d", sp.Blocks*512, sparseSize)
	}
}

// proofEnv is a drive in snapshot group g with a pinned read-only snapshot.
type proofEnv struct {
	dir, drive, pin string
	g               uint64
}

func setupProofEnv(t *testing.T) proofEnv {
	t.Helper()
	requireQuotaCap(t)
	if os.Geteuid() != 0 {
		t.Skip("foreign owners need root")
	}
	dir := testDir(t)
	drive := filepath.Join(dir, "@drive")
	if err := CreateSubvolume(drive); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteSubvolume(drive) })
	populateProofTree(t, drive)
	if err := EnableQuota(drive); err != nil {
		t.Fatal(err)
	}
	if err := RescanQuotaWait(drive); err != nil {
		t.Fatal(err)
	}
	g := QgroupID(1, 0xf1c1)
	if err := CreateQgroup(drive, g); err != nil {
		t.Fatal(err)
	}
	id, err := SubvolumeID(drive)
	if err != nil {
		t.Fatal(err)
	}
	if rescan, err := AssignQgroup(drive, QgroupID(0, id), g); err != nil {
		t.Fatal(err)
	} else if rescan {
		if err := RescanQuotaWait(drive); err != nil {
			t.Fatal(err)
		}
	}
	srcFd := openDirFd(t, drive)
	dirFd := openDirFd(t, dir)
	if err := CreateSnapshotInheritFD(srcFd, dirFd, "@pin", true, g); err != nil {
		t.Fatal(err)
	}
	pin := filepath.Join(dir, "@pin")
	t.Cleanup(func() { DeleteSubvolume(pin) })
	if ro, err := GetReadOnly(pin); err != nil || !ro {
		t.Fatalf("pin read-only = %v, %v", ro, err)
	}
	requireConsistent(t, pin)
	return proofEnv{dir: dir, drive: drive, pin: pin, g: g}
}

func requireConsistent(t *testing.T, path string) {
	t.Helper()
	syncFS(t, path)
	bad, err := QuotaInconsistent(path)
	if err != nil {
		t.Fatal(err)
	}
	if bad {
		t.Fatal("qgroups inconsistent")
	}
}

func syncFS(t *testing.T, path string) {
	t.Helper()
	fd := openDirFd(t, path)
	if err := unix.Syncfs(fd); err != nil {
		t.Fatal(err)
	}
}

// membershipOf returns the level-1 membership of the subvolume at path.
func membershipOf(t *testing.T, path string) (Membership, uint64) {
	t.Helper()
	id, err := SubvolumeID(path)
	if err != nil {
		t.Fatal(err)
	}
	parents, err := QgroupParents(openDirFd(t, path), QgroupID(0, id))
	if err != nil {
		t.Fatal(err)
	}
	m, g, err := ClassifyMembership(parents, 0)
	if err != nil {
		t.Fatal(err)
	}
	return m, g
}

// freshClone makes a new subvolume outside every group and clones the pin
// into it; cleanup deletes it.
func (e proofEnv) freshClone(t *testing.T, name string, c treeCloner, ctx context.Context) (string, error) {
	t.Helper()
	dst := filepath.Join(e.dir, name)
	if err := CreateSubvolume(dst); err != nil {
		t.Fatal(err)
	}
	if m, _ := membershipOf(t, dst); m != MemberNone {
		t.Fatalf("fresh subvolume %s is in a snapshot group", name)
	}
	err := c.clone(ctx, e.pin, dst)
	if err != nil {
		// The caller's cleanup on failure: delete the half-made copy.
		if derr := DeleteSubvolume(dst); derr != nil {
			t.Fatalf("clean up %s: %v", name, derr)
		}
		if _, serr := os.Lstat(dst); !errors.Is(serr, fs.ErrNotExist) {
			t.Fatalf("%s left behind after failure: %v", name, serr)
		}
		return "", err
	}
	t.Cleanup(func() { DeleteSubvolume(dst) })
	return dst, nil
}

type qgroupNumbers map[uint64]QuotaUsage

func (e proofEnv) numbers(t *testing.T, paths ...string) qgroupNumbers {
	t.Helper()
	syncFS(t, e.dir)
	n := qgroupNumbers{}
	for _, p := range paths {
		id, err := SubvolumeID(p)
		if err != nil {
			t.Fatal(err)
		}
		q := QgroupID(0, id)
		if n[q], err = GetQgroupUsage(p, q); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if n[e.g], err = GetQgroupUsage(e.pin, e.g); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestFICLONECrossGroupCloneKeepsQgroupsConsistent(t *testing.T) {
	e := setupProofEnv(t)
	before := e.numbers(t, e.drive, e.pin)

	dst, err := e.freshClone(t, "@clone", treeCloner{}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, dst)
	compareTrees(t, e.pin, dst)
	if m, _ := membershipOf(t, dst); m != MemberNone {
		t.Fatal("clone joined a snapshot group")
	}
	if m, g := membershipOf(t, e.pin); m != MemberExpected || g != e.g {
		t.Fatal("pin left its snapshot group")
	}

	// Accounting is exact: the kernel's running numbers equal a full rescan.
	live := e.numbers(t, e.drive, e.pin, dst)
	cid, _ := SubvolumeID(dst)
	clone := live[QgroupID(0, cid)]
	if clone.Referenced < denseSize {
		t.Fatalf("clone references %d bytes, want at least %d", clone.Referenced, denseSize)
	}
	if clone.Exclusive >= denseSize {
		t.Fatalf("clone owns %d exclusive bytes: data was copied, not reflinked", clone.Exclusive)
	}
	if live[e.g].Referenced != before[e.g].Referenced {
		t.Fatalf("group referenced %d -> %d", before[e.g].Referenced, live[e.g].Referenced)
	}
	if err := RescanQuotaWait(e.dir); err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, e.dir)
	rescanned := e.numbers(t, e.drive, e.pin, dst)
	for q, u := range live {
		r := rescanned[q]
		if u.Referenced != r.Referenced || u.Exclusive != r.Exclusive {
			t.Errorf("qgroup %s: live %d/%d, rescan %d/%d", FormatQgroupID(q), u.Referenced, u.Exclusive, r.Referenced, r.Exclusive)
		}
	}
}

// The clone's own quota is enforced independently of the snapshot group.
func TestFICLONECloneQuotaIsIndependent(t *testing.T) {
	e := setupProofEnv(t)
	dst, err := e.freshClone(t, "@clone", treeCloner{}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cid, err := SubvolumeID(dst)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 1 << 20
	if err := SetQgroupExclusiveLimit(dst, QgroupID(0, cid), limit); err != nil {
		t.Fatal(err)
	}
	group := e.numbers(t, e.pin)[e.g]
	f, err := os.OpenFile(filepath.Join(dst, "fill"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte{1}, 256<<10)
	var werr error
	for i := 0; i < 32 && werr == nil; i++ { // 8 MiB at most
		_, werr = f.Write(chunk)
	}
	if werr == nil {
		werr = f.Sync()
	}
	f.Close()
	if !errors.Is(werr, syscall.EDQUOT) {
		t.Fatalf("writing past the clone's limit: %v, want EDQUOT", werr)
	}
	requireConsistent(t, dst)
	if after := e.numbers(t, e.pin)[e.g]; after.Referenced != group.Referenced || after.Exclusive != group.Exclusive {
		t.Fatalf("snapshot group changed by writes to the clone: %+v -> %+v", group, after)
	}
}

// Special files fail the clone closed and the copy is removed.
func TestFICLONECloneRefusesSpecialFiles(t *testing.T) {
	for _, kind := range []struct {
		name string
		mode uint32
		dev  int
	}{
		{"fifo", unix.S_IFIFO | 0o600, 0},
		{"socket", unix.S_IFSOCK | 0o600, 0},
		{"chardev", unix.S_IFCHR | 0o600, int(unix.Mkdev(1, 3))},
	} {
		t.Run(kind.name, func(t *testing.T) {
			e := setupProofEnv(t)
			src := filepath.Join(e.dir, "@special")
			if err := CreateSubvolume(src); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteSubvolume(src) })
			if err := os.WriteFile(filepath.Join(src, "a"), []byte("a"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mknod(filepath.Join(src, "z"), kind.mode, kind.dev); err != nil {
				t.Fatal(err)
			}
			e.pin = src
			if _, err := e.freshClone(t, "@clone", treeCloner{}, context.Background()); !errors.Is(err, errSpecialFile) {
				t.Fatalf("err = %v, want errSpecialFile", err)
			}
			requireConsistent(t, e.dir)
		})
	}
}

// A quota failure part-way through, and a cancellation, both leave no copy
// behind and the qgroups consistent.
func TestFICLONECloneFailureCleansUp(t *testing.T) {
	e := setupProofEnv(t)
	n := 0
	quotaFail := treeCloner{cloneFile: func(dst, src int) error {
		if n++; n == 2 {
			return syscall.EDQUOT
		}
		return unix.IoctlFileClone(dst, src)
	}}
	if _, err := e.freshClone(t, "@quota", quotaFail, context.Background()); !errors.Is(err, syscall.EDQUOT) {
		t.Fatalf("err = %v, want EDQUOT", err)
	}
	requireConsistent(t, e.dir)

	ctx, cancel := context.WithCancel(context.Background())
	m := 0
	cancelling := treeCloner{cloneFile: func(dst, src int) error {
		if m++; m == 1 {
			cancel()
		}
		return unix.IoctlFileClone(dst, src)
	}}
	if _, err := e.freshClone(t, "@cancel", cancelling, ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	requireConsistent(t, e.dir)

	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := e.freshClone(t, "@precancel", treeCloner{}, ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	requireConsistent(t, e.dir)
}

// Repeated clones of the same pin stay consistent and faithful.
func TestFICLONERepeatedClones(t *testing.T) {
	e := setupProofEnv(t)
	for i := range 3 {
		dst, err := e.freshClone(t, fmt.Sprintf("@clone-%d", i), treeCloner{}, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		requireConsistent(t, dst)
		compareTrees(t, e.pin, dst)
	}
	if err := RescanQuotaWait(e.dir); err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, e.dir)
}

// copyFile stands in for FICLONE off btrfs, so the cloner's walk runs in
// unit CI on any filesystem.
func copyFile(dst, src int) error {
	buf := make([]byte, 64<<10)
	for {
		n, err := unix.Read(src, buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if _, err := unix.Write(dst, buf[:n]); err != nil {
			return err
		}
	}
}

func TestTreeClonerWalk(t *testing.T) {
	src := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(src, "f"), []byte("data"), 0o640))
	must(os.Link(filepath.Join(src, "f"), filepath.Join(src, "f-link")))
	must(os.Mkdir(filepath.Join(src, "d"), 0o700))
	must(os.WriteFile(filepath.Join(src, "d", "g"), []byte("g"), 0o600))
	must(os.Symlink("/etc/passwd", filepath.Join(src, "abs")))
	must(os.Symlink("d", filepath.Join(src, "dir-link")))
	c := treeCloner{cloneFile: copyFile}

	dst := t.TempDir()
	must(c.clone(context.Background(), src, dst))
	compareTrees(t, src, dst)
	if fi, err := os.Lstat(filepath.Join(dst, "dir-link")); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("dir-link followed: %v %v", fi, err)
	}

	must(unix.Mkfifo(filepath.Join(src, "z-fifo"), 0o600))
	if err := c.clone(context.Background(), src, t.TempDir()); !errors.Is(err, errSpecialFile) {
		t.Fatalf("fifo: err = %v, want errSpecialFile", err)
	}
	must(os.Remove(filepath.Join(src, "z-fifo")))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.clone(ctx, src, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: err = %v", err)
	}
}
