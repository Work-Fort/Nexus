// SPDX-License-Identifier: Apache-2.0

// nexus-secrets is a minimal helper that puts a VM's secret files on a
// read-only tmpfs, which the runtime bind-mounts into the VM. It needs
// CAP_SYS_ADMIN (mount) and CAP_CHOWN (file owners) via setcap, so the nexus
// daemon can remain unprivileged.
//
// Usage:
//
//	nexus-secrets mount [--allow-swap] <dir>
//	    mount a tmpfs on <dir> and write the files read as JSON from stdin
//	nexus-secrets unmount <dir>
//	    unmount the tmpfs on <dir>
//
// <dir> must be an empty directory owned by the caller, in a directory owned by
// the caller that no one else may write. The tmpfs is mounted nosuid, nodev,
// noexec and noswap. A kernel whose tmpfs has no noswap (before 6.4) is
// refused, unless --allow-swap is given: then the tmpfs is mounted without it,
// and secret files may be swapped out. The tmpfs root ends up root:root 0755
// and read-only, and each file has the mode, owner and group asked for. The
// input is
// {"files":[{"name":..., "content":<base64>, "mode":..., "uid":..., "gid":...}]}.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// tmpfsSize is each tmpfs's size: the content limit plus a page per file.
const tmpfsSize = domain.MaxSecretFilesBytes + domain.MaxSecretFiles*4096

// maxInputBytes bounds the JSON read from stdin (base64 content and framing).
const maxInputBytes = 2 * domain.MaxSecretFilesBytes

type input struct {
	Files []inputFile `json:"files"`
}

type inputFile struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

const usage = "usage: nexus-secrets mount [--allow-swap] <dir> | unmount <dir>"

type command struct {
	name      string
	dir       string
	allowSwap bool
}

// parseArgs parses the arguments after the program name.
func parseArgs(args []string) (command, error) {
	switch {
	case len(args) == 2 && args[0] == "mount" && args[1] != "--allow-swap":
		return command{name: "mount", dir: args[1]}, nil
	case len(args) == 3 && args[0] == "mount" && args[1] == "--allow-swap":
		return command{name: "mount", dir: args[2], allowSwap: true}, nil
	case len(args) == 2 && args[0] == "unmount":
		return command{name: "unmount", dir: args[1]}, nil
	}
	return command{}, errors.New(usage)
}

func main() {
	c, err := parseArgs(os.Args[1:])
	if err != nil {
		fail(err)
	}
	switch c.name {
	case "mount":
		err = mountCmd(c.dir, c.allowSwap, os.Stdin)
	case "unmount":
		err = unmountCmd(c.dir)
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "nexus-secrets: %v\n", err)
	os.Exit(1)
}

// readInput reads and validates the files.
func readInput(r io.Reader) ([]inputFile, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	defer clear(raw)
	if len(raw) > maxInputBytes {
		return nil, errors.New("input is too large")
	}
	var in input
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("input must be a JSON object with files")
	}
	files := make([]domain.SecretFile, len(in.Files))
	for i, f := range in.Files {
		files[i] = domain.SecretFile{Name: f.Name, Content: f.Content, Mode: f.Mode, UID: f.UID, GID: f.GID}
	}
	if _, err := domain.NormalizeSecretFiles(files); err != nil {
		return nil, err
	}
	for i := range in.Files {
		if in.Files[i].Mode == 0 {
			in.Files[i].Mode = domain.DefaultSecretMode
		}
	}
	return in.Files, nil
}

// checkPath checks that dir is a clean absolute path whose parent is a real
// directory owned by the caller that no one else may write.
func checkPath(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return fmt.Errorf("%s: must be a clean absolute path", dir)
	}
	parent := filepath.Dir(dir)
	if real, err := filepath.EvalSymlinks(parent); err != nil || real != parent {
		return fmt.Errorf("%s: must not lead through a symlink", parent)
	}
	var st unix.Stat_t
	if err := unix.Lstat(parent, &st); err != nil {
		return fmt.Errorf("%s: %w", parent, err)
	}
	return checkParent(parent, &st, uint32(os.Getuid()))
}

func checkParent(parent string, st *unix.Stat_t, uid uint32) error {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%s: not a directory", parent)
	case st.Uid != uid:
		return fmt.Errorf("%s: not owned by the caller", parent)
	case st.Mode&0o022 != 0:
		return fmt.Errorf("%s: writable by others", parent)
	}
	return nil
}

// checkTarget checks the directory to mount on: owned by the caller, empty,
// and no mount point yet (on the same device as its parent).
func checkTarget(st, parent *unix.Stat_t, uid uint32, empty bool) error {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return errors.New("not a directory")
	case st.Uid != uid:
		return errors.New("not owned by the caller")
	case st.Dev != parent.Dev:
		return errors.New("already a mount point")
	case !empty:
		return errors.New("not empty")
	}
	return nil
}

// checkMounted checks a directory to unmount: the root of a tmpfs, owned by
// the caller (set up part of the way) or root:root 0755 (set up).
func checkMounted(st, parent *unix.Stat_t, fsType int64, uid uint32) error {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return errors.New("not a directory")
	case fsType != unix.TMPFS_MAGIC:
		return errors.New("not a tmpfs")
	case st.Dev == parent.Dev:
		return errors.New("not a mount point")
	case st.Uid == uid:
	case st.Uid == 0 && st.Gid == 0 && st.Mode&0o7777 == 0o755:
	default:
		return errors.New("not a secrets tmpfs")
	}
	return nil
}

// openDir opens dir without following a symlink in its last component, and
// returns it with its own and its parent's stat.
func openDir(dir string) (fd int, st, parent unix.Stat_t, err error) {
	if err := checkPath(dir); err != nil {
		return -1, st, parent, err
	}
	fd, err = unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, parent, fmt.Errorf("open %s: %w", dir, err)
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, st, parent, fmt.Errorf("stat %s: %w", dir, err)
	}
	if err := unix.Lstat(filepath.Dir(dir), &parent); err != nil {
		_ = unix.Close(fd)
		return -1, st, parent, fmt.Errorf("stat %s: %w", filepath.Dir(dir), err)
	}
	return fd, st, parent, nil
}

func fdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// mountNoSwap mounts with opts and noswap. Where the kernel has no noswap, it
// fails, or with allowSwap warns and mounts with opts alone.
func mountNoSwap(mount func(opts string) error, opts string, allowSwap bool, warn io.Writer) error {
	err := mount(opts + ",noswap")
	// Kernels before 6.4 have no noswap.
	if !errors.Is(err, unix.EINVAL) {
		return err
	}
	if !allowSwap {
		return fmt.Errorf("the kernel has no tmpfs noswap (Linux 6.4+), so secret files could be swapped out; refused without --allow-swap: %w", err)
	}
	fmt.Fprintln(warn, "nexus-secrets: warning: the kernel has no tmpfs noswap; secret files may be swapped out")
	return mount(opts)
}

func mountCmd(dir string, allowSwap bool, stdin io.Reader) (err error) {
	files, err := readInput(stdin)
	if err != nil {
		return err
	}
	defer func() {
		for _, f := range files {
			clear(f.Content)
		}
	}()
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	fd, st, parent, err := openDir(dir)
	if err != nil {
		return err
	}
	names, err := readDirNames(fd)
	if err == nil {
		err = checkTarget(&st, &parent, uid, len(names) == 0)
	}
	if err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("%s: %w", dir, err)
	}
	// Mount on the directory just checked, not on whatever the path names now.
	opts := fmt.Sprintf("size=%d,nr_inodes=%d,mode=0700,uid=%d,gid=%d", tmpfsSize, domain.MaxSecretFiles+8, uid, gid)
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	err = mountNoSwap(func(opts string) error {
		return unix.Mount("tmpfs", fdPath(fd), "tmpfs", flags, opts)
	}, opts, allowSwap, os.Stderr)
	_ = unix.Close(fd)
	if err != nil {
		return fmt.Errorf("mount tmpfs on %s: %w", dir, err)
	}
	defer func() {
		if err != nil {
			_ = unix.Unmount(dir, unix.MNT_DETACH)
		}
	}()
	root, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer func() { _ = unix.Close(root) }()
	var rst unix.Stat_t
	var sfs unix.Statfs_t
	if err := unix.Fstat(root, &rst); err != nil {
		return err
	}
	if err := unix.Fstatfs(root, &sfs); err != nil {
		return err
	}
	if int64(sfs.Type) != unix.TMPFS_MAGIC || rst.Dev == parent.Dev || rst.Uid != uid {
		return fmt.Errorf("%s: the new tmpfs is not where it was mounted", dir)
	}
	for _, f := range files {
		if err := writeFile(root, f); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	if err := unix.Fchmod(root, 0o755); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	if err := unix.Fchown(root, 0, 0); err != nil {
		return fmt.Errorf("chown %s: %w", dir, err)
	}
	err = unix.Mount("", fdPath(root), "", flags|unix.MS_REMOUNT|unix.MS_RDONLY, "")
	if err != nil {
		return fmt.Errorf("remount %s read-only: %w", dir, err)
	}
	return nil
}

// writeFile creates f in dir, writes its content, then sets its mode and owner
// (in that order: the caller may not change a file it no longer owns).
func writeFile(dir int, f inputFile) error {
	fd, err := unix.Openat(dir, f.Name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	for b := f.Content; len(b) > 0; {
		n, err := unix.Write(fd, b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	if err := unix.Fchmod(fd, f.Mode); err != nil {
		return err
	}
	return unix.Fchown(fd, int(f.UID), int(f.GID))
}

func readDirNames(fd int) ([]string, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(dup), "dir")
	defer func() { _ = d.Close() }()
	return d.Readdirnames(-1)
}

func unmountCmd(dir string) error {
	fd, st, parent, err := openDir(dir)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return err
	}
	if err := checkMounted(&st, &parent, int64(sfs.Type), uint32(os.Getuid())); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if err := unix.Unmount(fdPath(fd), unix.MNT_DETACH); err != nil {
		return fmt.Errorf("unmount %s: %w", dir, err)
	}
	return nil
}
