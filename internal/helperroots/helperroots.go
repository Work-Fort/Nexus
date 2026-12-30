// SPDX-License-Identifier: Apache-2.0

// Package helperroots confines Nexus's privileged (setcap) helpers to
// directories Nexus owns.
//
// A helper loads the allowed roots, then opens every path it is given beneath
// one of them with openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) and works on the
// returned file descriptor (through /proc/self/fd/<n> where a path is needed),
// so a caller cannot point a helper at a path outside Nexus's directories,
// through a symlink or with "..".
//
// The roots are:
//
//   - compiled defaults for a dedicated system account: /var/lib/nexus and
//     /run/nexus (storage), /run/nexus/netns (network namespaces);
//   - for a personal install, the calling user's own Nexus directories:
//     $XDG_DATA_HOME/nexus, $XDG_STATE_HOME/nexus and $XDG_RUNTIME_DIR/nexus
//     (storage), $XDG_RUNTIME_DIR/nexus/netns and /tmp/nexus-netns-<uid>
//     (network namespaces). Each must be a directory owned by the caller that
//     no one else may write; others are skipped;
//   - roots an operator lists in the allowlist file (/etc/nexus/helper-roots),
//     one absolute path per line, or "netns <path>" for network namespaces.
//     The file and its directory must be owned by root and writable by no one
//     else, and the file must not be a symlink; otherwise every helper refuses
//     to run. A missing file adds nothing.
package helperroots

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// DefaultAllowlistPath is where operators list additional roots.
const DefaultAllowlistPath = "/etc/nexus/helper-roots"

// Kind selects which roots apply.
type Kind int

const (
	// Storage roots hold drives, snapshots, quotas and secret file mounts.
	Storage Kind = iota
	// NetNS roots hold persistent network namespace bind mounts.
	NetNS
)

// ErrOutside is returned for a path outside every allowed root.
var ErrOutside = errors.New("outside the directories Nexus owns")

// Root is one allowed directory.
type Root struct {
	Path string // clean absolute path as declared
	Real string // Path with symlinks in its ancestors resolved
	// User roots must be owned by UID and writable by no one else.
	User bool
}

// Roots is the set of allowed directories for one helper.
type Roots struct {
	roots []Root
	uid   uint32
}

// Options controls Load; the zero value is not useful, use Load.
type Options struct {
	Kind          Kind
	AllowlistPath string
	// AllowlistOwner is the UID the allowlist file and directory must belong
	// to (0 in production; tests use their own UID).
	AllowlistOwner uint32
	UID            uint32
	Home           string
	Getenv         func(string) string
	// System replaces the compiled system defaults (tests).
	System []string
}

// Load returns the roots of kind for the calling user.
func Load(kind Kind) (*Roots, error) {
	uid := uint32(os.Getuid())
	home := ""
	// The password database, not $HOME, names the caller's home directory.
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		home = u.HomeDir
	}
	return LoadWith(Options{
		Kind:          kind,
		AllowlistPath: DefaultAllowlistPath,
		UID:           uid,
		Home:          home,
		Getenv:        os.Getenv,
	})
}

// Allowlisted returns only the roots of kind that the operator lists in the root-owned
// allowlist file.
func Allowlisted(kind Kind) ([]string, error) {
	return readAllowlist(DefaultAllowlistPath, 0, kind)
}

func systemDefaults(kind Kind) []string {
	if kind == NetNS {
		return []string{"/run/nexus/netns"}
	}
	return []string{"/var/lib/nexus", "/run/nexus"}
}

// userDefaults lists the caller's own Nexus directories.
func userDefaults(o Options) []string {
	env := func(k, fallback string) string {
		if v := o.Getenv(k); filepath.IsAbs(v) {
			return v
		}
		return fallback
	}
	var out []string
	add := func(base string, sub ...string) {
		if base != "" && filepath.IsAbs(base) {
			out = append(out, filepath.Join(append([]string{base}, sub...)...))
		}
	}
	runtime := env("XDG_RUNTIME_DIR", "")
	if o.Kind == NetNS {
		add(runtime, "nexus", "netns")
		out = append(out, fmt.Sprintf("/tmp/nexus-netns-%d", o.UID))
		return out
	}
	dataFallback, stateFallback := "", ""
	if o.Home != "" {
		dataFallback = filepath.Join(o.Home, ".local", "share")
		stateFallback = filepath.Join(o.Home, ".local", "state")
	}
	add(env("XDG_DATA_HOME", dataFallback), "nexus")
	add(env("XDG_STATE_HOME", stateFallback), "nexus")
	if o.Home != "" {
		// The defaults, also when $XDG_*_HOME points elsewhere.
		add(dataFallback, "nexus")
		add(stateFallback, "nexus")
	}
	add(runtime, "nexus")
	return out
}

// LoadWith is Load with explicit inputs.
func LoadWith(o Options) (*Roots, error) {
	r := &Roots{uid: o.UID}
	system := o.System
	if system == nil {
		system = systemDefaults(o.Kind)
	}
	extra, err := readAllowlist(o.AllowlistPath, o.AllowlistOwner, o.Kind)
	if err != nil {
		return nil, err
	}
	for _, p := range append(system, extra...) {
		r.add(p, false)
	}
	for _, p := range userDefaults(o) {
		r.add(p, true)
	}
	return r, nil
}

func (r *Roots) add(p string, userRoot bool) {
	if !validRootPath(p) {
		return
	}
	for _, have := range r.roots {
		if have.Path == p {
			return
		}
	}
	real, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		real = filepath.Dir(p)
	}
	r.roots = append(r.roots, Root{Path: p, Real: filepath.Join(real, filepath.Base(p)), User: userRoot})
}

func validRootPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/"
}

// List returns the roots (for messages and tests).
func (r *Roots) List() []Root { return append([]Root(nil), r.roots...) }

// readAllowlist reads the operator's roots of kind. A missing file is empty;
// a file anyone but owner could change fails closed.
func readAllowlist(path string, owner uint32, kind Kind) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	dirFd, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(path), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("allowlist %s: %w", path, err)
	}
	defer func() { _ = unix.Close(dirFd) }()
	var dst unix.Stat_t
	if err := unix.Fstat(dirFd, &dst); err != nil {
		return nil, fmt.Errorf("allowlist %s: %w", path, err)
	}
	if err := checkOwned(&dst, owner); err != nil {
		return nil, fmt.Errorf("allowlist directory %s: %w", filepath.Dir(path), err)
	}
	fd, err := unix.Openat(dirFd, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("allowlist %s: %w (it must be a regular file, not a symlink)", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("allowlist %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("allowlist %s: not a regular file", path)
	}
	if err := checkOwned(&st, owner); err != nil {
		return nil, fmt.Errorf("allowlist %s: %w", path, err)
	}
	var out []string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lineKind := Storage
		if rest, ok := strings.CutPrefix(line, "netns "); ok {
			lineKind, line = NetNS, strings.TrimSpace(rest)
		}
		if !validRootPath(line) {
			return nil, fmt.Errorf("allowlist %s:%d: %q is not a clean absolute path other than /", path, n, line)
		}
		if lineKind == kind {
			out = append(out, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("allowlist %s: %w", path, err)
	}
	return out, nil
}

func checkOwned(st *unix.Stat_t, owner uint32) error {
	switch {
	case st.Uid != owner:
		return fmt.Errorf("must be owned by uid %d", owner)
	case st.Mode&0o022 != 0:
		return errors.New("must not be writable by group or others")
	}
	return nil
}

// match finds the root holding path and the path relative to it.
func (r *Roots) match(path string) (Root, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Root{}, "", fmt.Errorf("%s: must be a clean absolute path", path)
	}
	for _, root := range r.roots {
		for _, base := range []string{root.Path, root.Real} {
			if path == base {
				return root, ".", nil
			}
			if rel, ok := strings.CutPrefix(path, base+"/"); ok {
				return root, rel, nil
			}
		}
	}
	return Root{}, "", fmt.Errorf("%s: %w", path, ErrOutside)
}

// openRoot opens root without following symlinks and checks its owner.
func (r *Roots) openRoot(root Root) (int, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, root.Real, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("open root %s: %w", root.Path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("stat root %s: %w", root.Path, err)
	}
	switch {
	case root.User && (st.Uid != r.uid || st.Mode&0o022 != 0):
		err = fmt.Errorf("root %s: must be owned by uid %d and writable by no one else", root.Path, r.uid)
	case st.Mode&0o002 != 0:
		err = fmt.Errorf("root %s: must not be world-writable", root.Path)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Open opens path, which must be an allowed root or beneath one, without
// following any symlink. flags are added to O_CLOEXEC unless keepOpen is set
// (the fd is passed to an exec'd program).
func (r *Roots) Open(path string, flags int, keepOpen bool) (int, error) {
	root, rel, err := r.match(path)
	if err != nil {
		return -1, err
	}
	rootFd, err := r.openRoot(root)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(rootFd) }()
	if !keepOpen {
		flags |= unix.O_CLOEXEC
	}
	fd, err := unix.Openat2(rootFd, rel, &unix.OpenHow{
		Flags:   uint64(flags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("open %s beneath %s: %w", path, root.Path, err)
	}
	return fd, nil
}

// OpenParent opens the directory holding path (an allowed root or a directory
// beneath one) and returns it with path's last component, which is never ".",
// ".." or empty. path itself need not exist.
func (r *Roots) OpenParent(path string) (int, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, "", fmt.Errorf("%s: must be a clean absolute path", path)
	}
	name := filepath.Base(path)
	if name == "." || name == ".." || name == "" {
		return -1, "", fmt.Errorf("%s: bad name", path)
	}
	fd, err := r.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY, false)
	if err != nil {
		return -1, "", err
	}
	return fd, name, nil
}

// FdPath is the /proc path naming fd.
func FdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// FdDirPath names the directory fd refers to with a path whose last component
// is not the /proc magic link itself, so lstat(2) and programs that call it
// see the directory, not the link.
func FdDirPath(fd int) string { return FdPath(fd) + "/." }
