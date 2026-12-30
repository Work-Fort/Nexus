// SPDX-License-Identifier: Apache-2.0

// nexus-quota is a minimal helper that sets btrfs quota limits on subvolumes.
// It requires CAP_SYS_ADMIN (via setcap) so that the main nexus daemon can
// remain unprivileged.
//
// Every path must be a directory Nexus owns or beneath one (see package
// helperroots); it is opened without following symlinks and acted on through
// its file descriptor.
//
// Usage:
//
//	nexus-quota set-limit <path> <bytes>   — set max referenced bytes
//	nexus-quota set-limit-subvol <btrfs-dir> <subvolid> <bytes>
//	                                       — the same, naming the subvolume by ID
//	nexus-quota clear-limit <path>         — remove quota limit
//	nexus-quota group-ensure <btrfs-dir> <level-1 id> <bytes>
//	                                       — create the qgroup (e.g. 1/123) if
//	                                         missing and limit its exclusive bytes
//	nexus-quota group-assign <path> <level-1 id>
//	                                       — put the subvolume at path into the
//	                                         qgroup; rescans (and waits) when the
//	                                         kernel asks for it
//	nexus-quota group-detach <path> <level-1 id>
//	                                       — take the subvolume at path out of
//	                                         the qgroup and destroy it, when the
//	                                         subvolume is its only member
//	                                         (idempotent)
//	nexus-quota group-membership <path>    — print the level-1 qgroups the
//	                                         subvolume at path is in, as JSON
//	nexus-quota snapshot-inherit <src> <dest-dir> <name> <level-1 id> <ro|rw>
//	                                       — snapshot the subvolume src, which
//	                                         must be in the qgroup, as
//	                                         dest-dir/name, joining the qgroup
//	                                         as it is created (no rescan)
//	nexus-quota usage <path> [<qgroup id>] — print the subvolume's (or the
//	                                         qgroup's) usage and limits as JSON
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// roots are the directories the helper may act in.
var roots *helperroots.Roots

// confine opens path (an allowed root or a directory beneath one) without
// following symlinks and returns /proc/self/fd/<n> naming it. The fd stays
// open until the helper exits.
func confine(path string) (string, error) {
	fd, err := roots.Open(path, unix.O_PATH|unix.O_DIRECTORY, false)
	if err != nil {
		return "", err
	}
	return helperroots.FdDirPath(fd), nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: nexus-quota <set-limit|set-limit-subvol|clear-limit|group-ensure|group-assign|group-detach|group-membership|snapshot-inherit|usage> ...\n")
		os.Exit(1)
	}

	var err error
	if roots, err = helperroots.Load(helperroots.Storage); err != nil {
		exitOn(err)
	}

	switch os.Args[1] {
	case "set-limit":
		setLimit()
	case "set-limit-subvol":
		setLimitSubvol()
	case "clear-limit":
		clearLimit()
	case "group-ensure":
		exitOn(groupEnsure(os.Args[2:]))
	case "group-assign":
		exitOn(groupAssign(os.Args[2:]))
	case "group-detach":
		exitOn(groupDetach(os.Args[2:]))
	case "group-membership":
		exitOn(groupMembership(os.Args[2:]))
	case "snapshot-inherit":
		exitOn(snapshotInherit(os.Args[2:]))
	case "usage":
		exitOn(usage(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "nexus-quota: unknown command %q\n", os.Args[1])
		os.Exit(1)
	}
}

func setLimit() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: nexus-quota set-limit <path> <bytes>\n")
		os.Exit(1)
	}
	path, err := confine(os.Args[2])
	exitOn(err)

	maxBytes, err := strconv.ParseUint(os.Args[3], 10, 64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: invalid bytes %q: %v\n", os.Args[3], err)
		os.Exit(1)
	}
	if maxBytes == 0 {
		fmt.Fprintf(os.Stderr, "nexus-quota: bytes must be > 0 (use clear-limit to remove)\n")
		os.Exit(1)
	}

	ok, err := btrfs.IsSubvolume(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %v\n", err)
		os.Exit(1)
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "nexus-quota: %s is not a btrfs subvolume\n", os.Args[2])
		os.Exit(1)
	}

	// Enable quotas idempotently — on first call this turns on qgroup
	// accounting for the filesystem; subsequent calls are a no-op (EEXIST).
	// This eliminates the need for a separate "sudo nexus setup btrfs-quotas" step.
	if err := btrfs.EnableQuota(path); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: enable quota: %v\n", err)
		os.Exit(1)
	}

	if err := btrfs.SetQuota(path, maxBytes); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %v\n", err)
		os.Exit(1)
	}
}

func setLimitSubvol() {
	dir, id, maxBytes, err := parseSubvolArgs(os.Args[2:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %v\n", err)
		os.Exit(1)
	}
	name := dir
	dir, err = confine(dir)
	exitOn(err)

	ok, err := btrfs.IsBtrfs(dir)
	if err == nil && !ok {
		err = btrfs.ErrNotBtrfs
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %s: %v\n", name, err)
		os.Exit(1)
	}
	if err := btrfs.EnableQuota(dir); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: enable quota: %v\n", err)
		os.Exit(1)
	}
	if err := btrfs.SetQuotaByID(dir, id, maxBytes); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %v\n", err)
		os.Exit(1)
	}
}

// parseSubvolArgs validates the arguments of set-limit-subvol.
func parseSubvolArgs(args []string) (dir string, id, maxBytes uint64, err error) {
	if len(args) != 3 {
		return "", 0, 0, errors.New("usage: nexus-quota set-limit-subvol <btrfs-dir> <subvolid> <bytes>")
	}
	id, err = strconv.ParseUint(args[1], 10, 64)
	if err != nil {
		return "", 0, 0, fmt.Errorf("invalid subvolume id %q: %w", args[1], err)
	}
	if err := btrfs.CheckSubvolumeID(id); err != nil {
		return "", 0, 0, err
	}
	maxBytes, err = strconv.ParseUint(args[2], 10, 64)
	if err != nil {
		return "", 0, 0, fmt.Errorf("invalid bytes %q: %w", args[2], err)
	}
	if maxBytes == 0 {
		return "", 0, 0, errors.New("bytes must be > 0")
	}
	return args[0], id, maxBytes, nil
}

func clearLimit() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: nexus-quota clear-limit <path>\n")
		os.Exit(1)
	}
	path, err := confine(os.Args[2])
	exitOn(err)

	if err := btrfs.SetQuota(path, 0); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %v\n", err)
		os.Exit(1)
	}
}

// exitOn reports err and exits non-zero, or returns when it is nil.
func exitOn(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-quota: %v\n", err)
		os.Exit(1)
	}
}

// parseGroupArgs validates the arguments of group-ensure.
func parseGroupArgs(args []string) (dir string, group, maxBytes uint64, err error) {
	if len(args) != 3 {
		return "", 0, 0, errors.New("usage: nexus-quota group-ensure <btrfs-dir> <level-1 id> <bytes>")
	}
	if group, err = btrfs.ParseGroupQgroupID(args[1]); err != nil {
		return "", 0, 0, err
	}
	if maxBytes, err = strconv.ParseUint(args[2], 10, 64); err != nil {
		return "", 0, 0, fmt.Errorf("invalid bytes %q: %w", args[2], err)
	}
	if maxBytes == 0 {
		return "", 0, 0, errors.New("bytes must be > 0")
	}
	return args[0], group, maxBytes, nil
}

// groupEnsure creates a level-1 qgroup if it is missing and limits its
// exclusive bytes. Re-running it with another limit changes the limit.
func groupEnsure(args []string) error {
	name, group, maxBytes, err := parseGroupArgs(args)
	if err != nil {
		return err
	}
	dir, err := confine(name)
	if err != nil {
		return err
	}
	ok, err := btrfs.IsBtrfs(dir)
	if err == nil && !ok {
		err = btrfs.ErrNotBtrfs
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := btrfs.EnableQuota(dir); err != nil {
		return fmt.Errorf("enable quota: %w", err)
	}
	if err := btrfs.CreateQgroup(dir, group); err != nil {
		return err
	}
	return btrfs.SetQgroupExclusiveLimit(dir, group, maxBytes)
}

// parseAssignArgs validates the arguments of group-assign.
func parseAssignArgs(args []string) (path string, group uint64, err error) {
	if len(args) != 2 {
		return "", 0, errors.New("usage: nexus-quota group-assign <path> <level-1 id>")
	}
	if group, err = btrfs.ParseGroupQgroupID(args[1]); err != nil {
		return "", 0, err
	}
	return args[0], group, nil
}

// groupAssign puts the subvolume at path into a qgroup. Assigning a
// subvolume that shares data (an existing drive) leaves the qgroup numbers
// inconsistent; the helper then rescans and waits, so the limit holds again
// when it returns. Already being a member is no error.
func groupAssign(args []string) error {
	name, group, err := parseAssignArgs(args)
	if err != nil {
		return err
	}
	path, err := confine(name)
	if err != nil {
		return err
	}
	ok, err := btrfs.IsSubvolume(path)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s is not a btrfs subvolume", name)
	}
	id, err := btrfs.SubvolumeID(path)
	if err != nil {
		return err
	}
	if err := btrfs.EnableQuota(path); err != nil {
		return fmt.Errorf("enable quota: %w", err)
	}
	rescan, err := btrfs.AssignQgroup(path, btrfs.QgroupID(0, id), group)
	if err != nil {
		return err
	}
	if rescan {
		return btrfs.RescanQuotaWait(path)
	}
	return nil
}

// usageJSON is what usage prints.
type usageJSON struct {
	Qgroup        string `json:"qgroup"`
	Referenced    uint64 `json:"referenced"`
	Exclusive     uint64 `json:"exclusive"`
	MaxReferenced uint64 `json:"max_referenced"`
	MaxExclusive  uint64 `json:"max_exclusive"`
}

// usage prints the usage and limits of the subvolume at path, or of the
// named qgroup in path's filesystem. It reads sysfs and needs no capability.
func usage(args []string) error {
	if len(args) != 1 && len(args) != 2 {
		return errors.New("usage: nexus-quota usage <path> [<qgroup id>]")
	}
	path, err := confine(args[0])
	if err != nil {
		return err
	}
	var q uint64
	if len(args) == 2 {
		if q, err = btrfs.ParseQgroupID(args[1]); err != nil {
			return err
		}
	} else {
		id, err := btrfs.SubvolumeID(path)
		if err != nil {
			return err
		}
		q = btrfs.QgroupID(0, id)
	}
	u, err := btrfs.GetQgroupUsage(path, q)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(usageJSON{
		Qgroup: btrfs.FormatQgroupID(q), Referenced: u.Referenced, Exclusive: u.Exclusive,
		MaxReferenced: u.MaxReferenced, MaxExclusive: u.MaxExclusive,
	})
}

// membershipJSON is what group-membership prints.
type membershipJSON struct {
	Qgroup  string   `json:"qgroup"`
	Parents []string `json:"parents"`
}

// openSubvolume opens path (an allowed root or beneath one) for reading,
// without following symlinks, and checks that it is a btrfs subvolume root.
func openSubvolume(path string) (int, error) {
	fd, err := roots.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, false)
	if err != nil {
		return -1, err
	}
	ok, err := btrfs.IsSubvolume(helperroots.FdDirPath(fd))
	if err == nil && !ok {
		err = fmt.Errorf("%s is not a btrfs subvolume", path)
	}
	if err != nil {
		unix.Close(fd) //nolint:errcheck // already failing
		return -1, err
	}
	return fd, nil
}

// subvolParents returns the subvolume's level-0 qgroup and its parents.
func subvolParents(fd int) (uint64, []uint64, error) {
	id, err := btrfs.SubvolumeID(helperroots.FdDirPath(fd))
	if err != nil {
		return 0, nil, err
	}
	q := btrfs.QgroupID(0, id)
	parents, err := btrfs.QgroupParents(fd, q)
	if errors.Is(err, btrfs.ErrQuotaNotEnabled) {
		return q, nil, nil // quotas off: in no group
	}
	return q, parents, err
}

// groupMembership prints the subvolume's qgroup and the qgroups it is in.
// Any failure to read them is an error, never an empty list.
func groupMembership(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: nexus-quota group-membership <path>")
	}
	fd, err := openSubvolume(args[0])
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // read-only fd
	q, parents, err := subvolParents(fd)
	if err != nil {
		return err
	}
	out := membershipJSON{Qgroup: btrfs.FormatQgroupID(q), Parents: []string{}}
	for _, p := range parents {
		out.Parents = append(out.Parents, btrfs.FormatQgroupID(p))
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// snapshotArgs are the parsed arguments of snapshot-inherit.
type snapshotArgs struct {
	src, destDir, name string
	group              uint64
	readOnly           bool
}

// parseSnapshotArgs validates the arguments of snapshot-inherit.
func parseSnapshotArgs(args []string) (snapshotArgs, error) {
	if len(args) != 5 {
		return snapshotArgs{}, errors.New("usage: nexus-quota snapshot-inherit <src> <dest-dir> <name> <level-1 id> <ro|rw>")
	}
	a := snapshotArgs{src: args[0], destDir: args[1], name: args[2]}
	if err := btrfs.ValidateSnapshotName(a.name); err != nil {
		return snapshotArgs{}, err
	}
	g, err := btrfs.ParseGroupQgroupID(args[3])
	if err != nil {
		return snapshotArgs{}, err
	}
	if g>>48 != 1 {
		return snapshotArgs{}, fmt.Errorf("%w: %q: want a level-1 qgroup", btrfs.ErrInvalidQgroupID, args[3])
	}
	a.group = g
	switch args[4] {
	case "ro":
		a.readOnly = true
	case "rw":
	default:
		return snapshotArgs{}, fmt.Errorf("mode %q: want ro or rw", args[4])
	}
	return a, nil
}

// snapshotInherit snapshots a subvolume that is in a level-1 qgroup so that
// the snapshot joins the same qgroup as it is created. The source and the
// destination directory are opened once, beneath the allowed roots, and the
// snapshot is made on those descriptors. A source that is not in exactly the
// named qgroup is refused.
func snapshotInherit(args []string) error {
	a, err := parseSnapshotArgs(args)
	if err != nil {
		return err
	}
	srcFd, err := openSubvolume(a.src)
	if err != nil {
		return err
	}
	defer unix.Close(srcFd) //nolint:errcheck // read-only fd
	dstFd, err := roots.Open(a.destDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, false)
	if err != nil {
		return err
	}
	defer unix.Close(dstFd) //nolint:errcheck // read-only fd
	_, parents, err := subvolParents(srcFd)
	if err != nil {
		return err
	}
	m, _, err := btrfs.ClassifyMembership(parents, a.group)
	if err != nil {
		return fmt.Errorf("%s: %w", a.src, err)
	}
	if m != btrfs.MemberExpected {
		return fmt.Errorf("%s: %w: in no level-1 qgroup, want %s", a.src, btrfs.ErrQgroupMembership, btrfs.FormatQgroupID(a.group))
	}
	return btrfs.CreateSnapshotInheritFD(srcFd, dstFd, a.name, a.readOnly, a.group)
}

// groupDetach takes the subvolume at path out of a level-1 qgroup and
// destroys the qgroup, undoing a snapshot group that a drive joined before
// it had any snapshot. It refuses while the qgroup has any other member
// (the drive's snapshots, or another volume). Already being out of the
// qgroup, or the qgroup being gone, is no error.
func groupDetach(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: nexus-quota group-detach <path> <level-1 id>")
	}
	group, err := btrfs.ParseGroupQgroupID(args[1])
	if err != nil {
		return err
	}
	fd, err := openSubvolume(args[0])
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // read-only fd
	path := helperroots.FdDirPath(fd)
	q, _, err := subvolParents(fd)
	if err != nil {
		return err
	}
	members, err := btrfs.QgroupMembers(fd, group)
	if errors.Is(err, btrfs.ErrQuotaNotEnabled) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, m := range members {
		if m != q {
			return fmt.Errorf("qgroup %s has another member %s (a snapshot or another volume); not detaching",
				btrfs.FormatQgroupID(group), btrfs.FormatQgroupID(m))
		}
	}
	// Never rescan here: the daemon detaches every unused group at start,
	// and a full-filesystem rescan per group would run without the
	// operator's consent. When the kernel marks qgroups inconsistent, the
	// operator runs one rescan per node after all groups are detached, and
	// first snapshot joins fail closed until then.
	if _, err := btrfs.RemoveQgroupRelation(path, q, group); err != nil {
		return err
	}
	return btrfs.DestroyQgroup(path, group)
}
