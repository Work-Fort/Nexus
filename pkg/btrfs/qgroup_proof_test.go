// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Real-btrfs proofs of the zero-new-capability clone design: CoW clones of
// ungrouped drives, detaching an unused snapshot group, detecting shared
// extents before a first join, cloning grouped drives out of their group by
// btrfs send | btrfs receive, and detecting external sharing of an already
// grouped source. Every step must leave
// /sys/fs/btrfs/<fsid>/qgroups/inconsistent explicitly at 0
// (RequireQgroupsConsistent). Like the other quota tests they need btrfs and
// CAP_SYS_ADMIN; they also need root for the foreign owners and the btrfs
// CLI for send and receive.

const (
	proofUID = 4242
	proofGID = 4343
)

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
	dense := bytes.Repeat([]byte("nexus-qgroup-proof\n"), denseSize/20)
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

// proofFS is a directory on a quota-enabled btrfs with consistent qgroups.
func proofFS(t *testing.T) string {
	t.Helper()
	requireQuotaCap(t)
	if os.Geteuid() != 0 {
		t.Skip("foreign owners need root")
	}
	requireBtrfsCLI(t)
	dir := testDir(t)
	if err := EnableQuota(dir); err != nil {
		t.Fatal(err)
	}
	if err := RescanQuotaWait(dir); err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, dir, "setup")
	return dir
}

// newDrive makes a subvolume filled with the proof tree; cleanup deletes it.
func newDrive(t *testing.T, dir, name string) string {
	t.Helper()
	drive := filepath.Join(dir, name)
	if err := CreateSubvolume(drive); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteSubvolume(drive) })
	populateProofTree(t, drive)
	return drive
}

// requireConsistent commits the running transaction and requires positive
// evidence that the qgroup numbers are consistent.
func requireConsistent(t *testing.T, path, step string) {
	t.Helper()
	syncFS(t, path)
	if err := RequireQgroupsConsistent(path); err != nil {
		t.Fatalf("%s: %v", step, err)
	}
}

func syncFS(t *testing.T, path string) {
	t.Helper()
	fd := openDirFd(t, path)
	if err := unix.Syncfs(fd); err != nil {
		t.Fatal(err)
	}
}

// waitCleaner waits for deleted subvolumes under dir to be dropped and
// their accounting committed.
func waitCleaner(t *testing.T, dir string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "btrfs", "subvolume", "sync", dir).CombinedOutput(); err != nil {
		t.Fatalf("btrfs subvolume sync: %v: %s", err, out)
	}
	syncFS(t, dir)
	syncFS(t, dir)
}

// membershipOf returns the level-1 membership of the subvolume at path.
func membershipOf(t *testing.T, path string) (Membership, uint64) {
	t.Helper()
	id, err := SubvolumeID(path)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	parents, err := QgroupParents(fd, QgroupID(0, id))
	if err != nil {
		t.Fatal(err)
	}
	m, g, err := ClassifyMembership(parents, 0)
	if err != nil {
		t.Fatal(err)
	}
	return m, g
}

func requireUngrouped(t *testing.T, path, step string) {
	t.Helper()
	if m, g := membershipOf(t, path); m != MemberNone {
		t.Fatalf("%s: %s is in snapshot group %s", step, path, FormatQgroupID(g))
	}
}

func level0(t *testing.T, path string) uint64 {
	t.Helper()
	id, err := SubvolumeID(path)
	if err != nil {
		t.Fatal(err)
	}
	return QgroupID(0, id)
}

// usage reads qgroup q without committing first: the numbers may be stale.
func usage(t *testing.T, path string, q uint64) QuotaUsage {
	t.Helper()
	u, err := GetQgroupUsage(path, q)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// committedUsage commits the running transaction, then reads qgroup q.
func committedUsage(t *testing.T, path string, q uint64) QuotaUsage {
	t.Helper()
	syncFS(t, path)
	return usage(t, path, q)
}

// joinGroup creates qgroup g and makes the subvolume at path its member,
// rescanning when the kernel asks for it.
func joinGroup(t *testing.T, path string, g uint64) (rescanned bool) {
	t.Helper()
	if err := CreateQgroup(path, g); err != nil {
		t.Fatal(err)
	}
	rescan, err := AssignQgroup(path, level0(t, path), g)
	if err != nil {
		t.Fatal(err)
	}
	if rescan {
		if err := RescanQuotaWait(path); err != nil {
			t.Fatal(err)
		}
	}
	return rescan
}

// removeRelation drops the src -> dst qgroup relation (btrfs qgroup remove)
// and reports whether the kernel asked for a rescan. Test-only: it is not a
// capability of the package.
func removeRelation(path string, src, dst uint64) (bool, error) {
	args := ioctlQgroupAssignArgs{Assign: 0, Src: src, Dst: dst}
	r, err := ioctlPath(path, iocQgroupAssign, unsafe.Pointer(&args))
	return r > 0, err
}

// destroyQgroup destroys qgroup q (btrfs qgroup destroy). Test-only.
func destroyQgroup(path string, q uint64) error {
	args := ioctlQgroupCreateArgs{Create: 0, Qgroupid: q}
	_, err := ioctlPath(path, iocQgroupCreate, unsafe.Pointer(&args))
	return err
}

// writeFile overwrites part of name in dir, so the clone's extents diverge.
func writeFile(t *testing.T, dir, name string, b byte) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{b}, 256<<10), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// requireLiveMatchesRescan checks that the kernel's running numbers for the
// qgroups equal a full rescan.
func requireLiveMatchesRescan(t *testing.T, dir string, qgroups ...uint64) {
	t.Helper()
	syncFS(t, dir)
	live := map[uint64]QuotaUsage{}
	for _, q := range qgroups {
		live[q] = usage(t, dir, q)
	}
	if err := RescanQuotaWait(dir); err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, dir, "rescan")
	for _, q := range qgroups {
		r := usage(t, dir, q)
		if u := live[q]; u.Referenced != r.Referenced || u.Exclusive != r.Exclusive {
			t.Errorf("qgroup %s: live %d/%d, rescan %d/%d", FormatQgroupID(q), u.Referenced, u.Exclusive, r.Referenced, r.Exclusive)
		}
	}
}

// cowClones makes three writable CoW clones (snapshots without inherit) of
// the ungrouped drive, writing to each while the earlier ones exist, then
// writes to all of them and the drive at once. Qgroups stay consistent
// throughout and the live numbers equal a rescan.
func cowClones(t *testing.T, dir, drive string) {
	t.Helper()
	requireUngrouped(t, drive, "before cloning")
	qgroups := []uint64{level0(t, drive)}
	var clones []string
	for i := range 3 {
		c := filepath.Join(dir, fmt.Sprintf("@cow-%d", i))
		if err := CreateSnapshot(drive, c, false); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { DeleteSubvolume(c) })
		requireConsistent(t, dir, fmt.Sprintf("clone %d", i))
		requireUngrouped(t, c, fmt.Sprintf("clone %d", i))
		writeFile(t, c, "dense", byte('a'+i))
		requireConsistent(t, dir, fmt.Sprintf("write clone %d", i))
		clones = append(clones, c)
		qgroups = append(qgroups, level0(t, c))
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(clones)+1)
	for i, p := range append([]string{drive}, clones...) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := os.OpenFile(filepath.Join(p, fmt.Sprintf("concurrent-%d", i)), os.O_WRONLY|os.O_CREATE, 0o644)
			if err == nil {
				_, err = f.Write(bytes.Repeat([]byte{byte(i)}, 1<<20))
				if cerr := f.Close(); err == nil {
					err = cerr
				}
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	requireConsistent(t, dir, "concurrent writes")
	requireLiveMatchesRescan(t, dir, qgroups...)
}

func TestProofUngroupedCoWClonesKeepQgroupsConsistent(t *testing.T) {
	dir := proofFS(t)
	drive := newDrive(t, dir, "@drive")
	requireConsistent(t, dir, "drive")
	cowClones(t, dir, drive)
}

func TestProofDetachUnusedGroupThenCoWClones(t *testing.T) {
	dir := proofFS(t)
	drive := newDrive(t, dir, "@drive")
	g := QgroupID(1, 0xde7a)
	syncFS(t, dir)
	if joinGroup(t, drive, g) {
		t.Log("joining the unshared drive needed a rescan")
	}
	requireConsistent(t, dir, "join 1/G")
	if m, got := membershipOf(t, drive); m != MemberExpected || got != g {
		t.Fatalf("drive not in %s", FormatQgroupID(g))
	}

	// Detach: drop 0/<id> from 1/G, then destroy the empty 1/G.
	syncFS(t, dir)
	rescan, err := removeRelation(drive, level0(t, drive), g)
	if err != nil {
		t.Fatal(err)
	}
	if rescan {
		t.Fatal("detaching the drive from its unused group marked qgroups inconsistent")
	}
	requireConsistent(t, dir, "remove relation")
	if err := destroyQgroup(drive, g); err != nil {
		t.Fatal(err)
	}
	if ok, err := QgroupExists(drive, g); err != nil || ok {
		t.Fatalf("group still exists after destroy: %v, %v", ok, err)
	}
	requireConsistent(t, dir, "destroy 1/G")
	requireUngrouped(t, drive, "after detach")
	cowClones(t, dir, drive)
}

// An ungrouped seed shares its extents with a CoW clone: right after the
// clone both level-0 qgroups show Exclusive < Referenced once the
// transaction is committed. Deleting the clone makes the seed exclusive
// again before it joins a group. The first join of a populated seed may need
// a one-time rescan; every snapshot-inherit into the group after it keeps
// qgroups consistent with no rescan.
func TestProofSharedExtentDetectionOnFirstJoin(t *testing.T) {
	dir := proofFS(t)
	seed := newDrive(t, dir, "@seed")
	sq := level0(t, seed)
	if u := committedUsage(t, dir, sq); u.Exclusive != u.Referenced {
		t.Fatalf("fresh seed shares extents: %+v", u)
	}

	clone := filepath.Join(dir, "@clone")
	if err := CreateSnapshot(seed, clone, false); err != nil {
		t.Fatal(err)
	}
	cloneDeleted := false
	t.Cleanup(func() {
		if !cloneDeleted {
			DeleteSubvolume(clone)
		}
	})
	cq := level0(t, clone)
	// Before the commit the numbers may still show the seed unshared: a
	// detector must commit (syncfs) before it reads them.
	stale := usage(t, dir, sq)
	t.Logf("seed before syncfs: referenced %d exclusive %d (stale=%v)", stale.Referenced, stale.Exclusive, stale.Exclusive >= stale.Referenced)
	s, c := committedUsage(t, dir, sq), usage(t, dir, cq)
	if s.Exclusive >= s.Referenced {
		t.Fatalf("seed after clone and syncfs: exclusive %d >= referenced %d: sharing not detected", s.Exclusive, s.Referenced)
	}
	if c.Exclusive >= c.Referenced {
		t.Fatalf("clone after syncfs: exclusive %d >= referenced %d: sharing not detected", c.Exclusive, c.Referenced)
	}
	requireConsistent(t, dir, "clone")

	if err := DeleteSubvolume(clone); err != nil {
		t.Fatal(err)
	}
	cloneDeleted = true
	waitCleaner(t, dir)
	var u QuotaUsage
	for range 50 { // the cleaner's accounting lands in a later commit
		if u = committedUsage(t, dir, sq); u.Exclusive == u.Referenced {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if u.Exclusive != u.Referenced {
		t.Fatalf("seed after the clone is gone: exclusive %d != referenced %d", u.Exclusive, u.Referenced)
	}
	requireConsistent(t, dir, "delete clone")

	g := QgroupID(1, 0x5eed)
	if joinGroup(t, seed, g) {
		t.Log("first join of the populated seed needed a one-time rescan")
	}
	requireConsistent(t, dir, "first join")
	// After the first join, snapshot-inherit into the group never needs a
	// rescan: snapInGroup checks consistency without rescanning.
	for i := range 3 {
		snapInGroup(t, dir, seed, fmt.Sprintf("@seed-snap%d", i), g)
		writeFile(t, seed, "dense", byte('p'+i))
		requireConsistent(t, dir, fmt.Sprintf("inherit %d after first join", i))
	}
}

// recvClone streams `btrfs send snap` straight into `btrfs receive dest`
// through an io.Pipe, checking the stream is of exactly the subvolume
// expected. On any failure it deletes whatever receive left under dest.
// It returns the received subvolume, writable.
func recvClone(t *testing.T, ctx context.Context, snap, dest, expected string) (string, error) {
	t.Helper()
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	sendErr := make(chan error, 1)
	go func() {
		err := SendContext(ctx, snap, "", pw)
		pw.CloseWithError(err)
		sendErr <- err
	}()
	sr := NewBoundedStreamReader(pr, expected, 0)
	err := ReceiveContext(ctx, dest, sr)
	pr.CloseWithError(errors.New("receive finished"))
	serr := <-sendErr
	err = errors.Join(err, sr.Err(), serr, ctx.Err())
	got := filepath.Join(dest, filepath.Base(snap))
	if err == nil {
		err = SetReadOnly(got, false)
	}
	if err != nil {
		entries, _ := os.ReadDir(dest)
		for _, e := range entries {
			if derr := DeleteSubvolume(filepath.Join(dest, e.Name())); derr != nil {
				t.Fatalf("clean up %s: %v", e.Name(), derr)
			}
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Fatalf("receive left %d entries behind after failure", len(entries))
		}
		return "", err
	}
	t.Cleanup(func() { DeleteSubvolume(got) })
	return got, nil
}

// groupedDrive is a proof drive in snapshot group g.
func groupedDrive(t *testing.T, dir string, g uint64) string {
	t.Helper()
	drive := newDrive(t, dir, "@drive")
	syncFS(t, dir)
	if joinGroup(t, drive, g) {
		t.Log("first join of the populated drive needed a one-time rescan")
	}
	requireConsistent(t, dir, "join 1/G")
	return drive
}

// snapInGroup makes a read-only snapshot of drive in group g by
// snapshot-inherit; cleanup deletes it.
func snapInGroup(t *testing.T, dir, drive, name string, g uint64) string {
	t.Helper()
	if err := CreateSnapshotInheritFD(openDirFd(t, drive), openDirFd(t, dir), name, true, g); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, name)
	t.Cleanup(func() { DeleteSubvolume(snap) })
	// No rescan: the inherit itself must leave the qgroups consistent.
	requireConsistent(t, dir, "snapshot-inherit "+name)
	if m, got := membershipOf(t, snap); m != MemberExpected || got != g {
		t.Fatalf("%s not in its group", name)
	}
	return snap
}

func TestProofGroupedSendReceiveClones(t *testing.T) {
	dir := proofFS(t)
	g := QgroupID(1, 0x5e4d)
	drive := groupedDrive(t, dir, g)
	ctx := context.Background()

	snap1 := snapInGroup(t, dir, drive, "@snap1", g)
	requireConsistent(t, dir, "snap1")
	before := committedUsage(t, dir, g)
	clone1, err := recvClone(t, ctx, snap1, filepath.Join(dir, "recv1"), "@snap1")
	if err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, dir, "receive clone1")
	requireUngrouped(t, clone1, "clone1")
	compareTrees(t, snap1, clone1)
	if after := committedUsage(t, dir, g); after != before {
		t.Fatalf("receiving clone1 changed the group: %+v -> %+v", before, after)
	}

	snap2 := snapInGroup(t, dir, drive, "@snap2", g)
	requireConsistent(t, dir, "snap2 with clone1")
	writeFile(t, drive, "dense", 'z')
	requireConsistent(t, dir, "write drive")
	before = committedUsage(t, dir, g)
	clone2, err := recvClone(t, ctx, snap2, filepath.Join(dir, "recv2"), "@snap2")
	if err != nil {
		t.Fatal(err)
	}
	requireConsistent(t, dir, "receive clone2")
	requireUngrouped(t, clone2, "clone2")
	compareTrees(t, snap2, clone2)
	if after := committedUsage(t, dir, g); after != before {
		t.Fatalf("receiving clone2 changed the group: %+v -> %+v", before, after)
	}

	snap3 := snapInGroup(t, dir, drive, "@snap3", g)
	requireConsistent(t, dir, "snap3 with both clones")
	requireLiveMatchesRescan(t, dir, g, level0(t, drive), level0(t, snap1), level0(t, snap2), level0(t, snap3), level0(t, clone1), level0(t, clone2))

	// Each clone's own quota is enforced without touching the group.
	group := committedUsage(t, dir, g)
	for _, c := range []string{clone1, clone2} {
		u := committedUsage(t, dir, level0(t, c))
		if err := SetQuota(c, u.Referenced+(1<<20)); err != nil {
			t.Fatal(err)
		}
		if werr := fill(c); !errors.Is(werr, syscall.EDQUOT) {
			t.Fatalf("writing past %s's limit: %v, want EDQUOT", c, werr)
		}
		requireConsistent(t, dir, "EDQUOT on "+filepath.Base(filepath.Dir(c)))
	}
	if after := committedUsage(t, dir, g); after.Referenced != group.Referenced || after.Exclusive != group.Exclusive {
		t.Fatalf("group changed by writes to the clones: %+v -> %+v", group, after)
	}
	if after := usage(t, dir, g); after.MaxReferenced != group.MaxReferenced || after.MaxExclusive != group.MaxExclusive {
		t.Fatalf("group limits changed: %+v -> %+v", group, after)
	}
}

// fill writes up to 8 MiB into dir, returning the first write or sync error.
func fill(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "fill"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	chunk := bytes.Repeat([]byte{1}, 256<<10)
	for range 32 {
		if _, err := f.Write(chunk); err != nil {
			return err
		}
	}
	return f.Sync()
}

// cancelAfter cancels its context after the first read.
type cancelAfter struct {
	r      io.Reader
	cancel context.CancelFunc
	n      int
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	if c.n++; c.n == 2 {
		c.cancel()
	}
	return c.r.Read(p)
}

// A wrong source name, a cancellation before and during the stream, all
// fail closed: nothing is left under the destination and the qgroups stay
// consistent.
func TestProofSendReceiveFailureCleansUp(t *testing.T) {
	dir := proofFS(t)
	g := QgroupID(1, 0x5e4e)
	drive := groupedDrive(t, dir, g)
	snap := snapInGroup(t, dir, drive, "@snap", g)
	requireConsistent(t, dir, "snap")

	if _, err := recvClone(t, context.Background(), snap, filepath.Join(dir, "wrong"), "@other"); err == nil {
		t.Fatal("a stream of @snap was accepted as @other")
	}
	requireConsistent(t, dir, "wrong name")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := recvClone(t, ctx, snap, filepath.Join(dir, "precancel"), "@snap"); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled: err = %v", err)
	}
	requireConsistent(t, dir, "pre-cancelled")

	// Cancel mid-stream: receive is killed part-way.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	dest := filepath.Join(dir, "midcancel")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(SendContext(ctx, snap, "", pw)) }()
	sr := NewBoundedStreamReader(&cancelAfter{r: pr, cancel: cancel}, "@snap", 0)
	err := errors.Join(ReceiveContext(ctx, dest, sr), ctx.Err())
	pr.CloseWithError(errors.New("receive finished"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-stream cancel: err = %v", err)
	}
	entries, _ := os.ReadDir(dest)
	for _, e := range entries {
		if derr := DeleteSubvolume(filepath.Join(dest, e.Name())); derr != nil {
			t.Fatalf("clean up %s: %v", e.Name(), derr)
		}
	}
	if entries, _ := os.ReadDir(dest); len(entries) != 0 {
		t.Fatalf("%d entries left after mid-stream cancel", len(entries))
	}
	requireConsistent(t, dir, "mid-stream cancel")
	waitCleaner(t, dir)
	requireConsistent(t, dir, "after cleanup")
}

// reflinkFile clones src into dst with FICLONE: the extents are shared,
// not copied.
func reflinkFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err != nil {
		t.Fatalf("FICLONE %s -> %s: %v", src, dst, err)
	}
}

// On a source already in its group, internal sharing (drive and its in-group
// snapshot) keeps 1/G.Exclusive == 1/G.Referenced, and sharing with any
// subvolume outside the group (here a FICLONE reflink into an ungrouped
// subvolume, which keeps the accounting consistent) shows as
// 1/G.Exclusive < 1/G.Referenced, so it is detectable before another
// inherit.
func TestProofGroupedSourceExternalSharingDetected(t *testing.T) {
	dir := proofFS(t)
	g := QgroupID(1, 0xe47e)
	drive := groupedDrive(t, dir, g)
	snapInGroup(t, dir, drive, "@in", g)
	if u := committedUsage(t, dir, g); u.Exclusive != u.Referenced {
		t.Fatalf("group with only internal sharing: exclusive %d != referenced %d", u.Exclusive, u.Referenced)
	}
	requireConsistent(t, dir, "in-group snapshot")

	ext := filepath.Join(dir, "@external")
	if err := CreateSubvolume(ext); err != nil {
		t.Fatal(err)
	}
	extDeleted := false
	t.Cleanup(func() {
		if !extDeleted {
			DeleteSubvolume(ext)
		}
	})
	requireUngrouped(t, ext, "external subvolume")
	reflinkFile(t, filepath.Join(drive, "dense"), filepath.Join(ext, "dense"))
	requireConsistent(t, dir, "external reflink")
	if u := committedUsage(t, dir, g); u.Exclusive >= u.Referenced {
		t.Fatalf("external sharing not detected: exclusive %d >= referenced %d", u.Exclusive, u.Referenced)
	}
	requireLiveMatchesRescan(t, dir, g, level0(t, drive), level0(t, ext))

	if err := DeleteSubvolume(ext); err != nil {
		t.Fatal(err)
	}
	extDeleted = true
	waitCleaner(t, dir)
	var u QuotaUsage
	for range 50 {
		if u = committedUsage(t, dir, g); u.Exclusive == u.Referenced {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if u.Exclusive != u.Referenced {
		t.Fatalf("group after the external reflink is gone: exclusive %d != referenced %d", u.Exclusive, u.Referenced)
	}
	snapInGroup(t, dir, drive, "@in2", g)
	requireConsistent(t, dir, "inherit after external sharing ended")
}

// The exported detach helpers: a group with a second member is visible as
// such (detaching is refused then); once the drive is its only member the
// relation and the group can be removed, and doing it again is no error.
func TestProofGroupDetachHelpers(t *testing.T) {
	dir := proofFS(t)
	g := QgroupID(1, 0xde7b)
	drive := groupedDrive(t, dir, g)
	snap := snapInGroup(t, dir, drive, "@snap", g)
	dq, sq := level0(t, drive), level0(t, snap)

	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// The parent directory gives the same IDs as opening the subvolumes, also
	// for one of two namesakes, in a plain directory beneath.
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	namesake := filepath.Join(sub, filepath.Base(drive))
	if err := CreateSubvolume(namesake); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]uint64{drive: dq, snap: sq, namesake: level0(t, namesake)} {
		if id, err := SubvolumeIDAt(openDirFd(t, filepath.Dir(p)), filepath.Base(p)); err != nil || id != want {
			t.Fatalf("SubvolumeIDAt(%s) = %d, %v; want %d", p, id, err, want)
		}
	}
	if _, err := SubvolumeIDAt(fd, "sub"); !errors.Is(err, ErrNotSubvolume) {
		t.Fatalf("plain directory: err = %v, want ErrNotSubvolume", err)
	}
	members := func() []uint64 {
		t.Helper()
		m, err := QgroupMembers(fd, g)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(m)
		return m
	}
	want := []uint64{dq, sq}
	slices.Sort(want)
	if got := members(); !slices.Equal(got, want) {
		t.Fatalf("members = %v, want %v", got, want)
	}

	if err := DeleteSubvolume(snap); err != nil {
		t.Fatal(err)
	}
	waitCleaner(t, dir)
	// A kernel may keep the deleted snapshot's qgroup and its relation.
	if _, err := RemoveQgroupRelation(dir, sq, g); err != nil {
		t.Fatal(err)
	}
	if got := members(); !slices.Equal(got, []uint64{dq}) {
		t.Fatalf("members = %v, want only the drive %d", got, dq)
	}

	for i := range 2 {
		rescan, err := RemoveQgroupRelation(dir, dq, g)
		if err != nil {
			t.Fatalf("remove relation, call %d: %v", i+1, err)
		}
		if rescan {
			t.Fatalf("remove relation, call %d: marked qgroups inconsistent", i+1)
		}
		if err := DestroyQgroup(dir, g); err != nil {
			t.Fatalf("destroy, call %d: %v", i+1, err)
		}
		requireConsistent(t, dir, "detach")
	}
	if ok, err := QgroupExists(dir, g); err != nil || ok {
		t.Fatalf("group still exists: %v, %v", ok, err)
	}
	requireUngrouped(t, drive, "after detach")
}
