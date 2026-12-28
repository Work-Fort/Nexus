// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// KVMState summarizes the KVM handles held by a VMM process.
type KVMState struct {
	VM    bool `json:"vm"`
	VCPUs int  `json:"vcpus"`
}

const (
	kvmVMTarget     = "anon_inode:kvm-vm"
	kvmVCPUTargetPf = "anon_inode:kvm-vcpu:"
)

// VerifyActiveKVM requires the process to hold a KVM VM fd and at least one
// vCPU fd. An open /dev/kvm alone proves nothing and is refused.
func VerifyActiveKVM(procRoot string, pid int) (KVMState, error) {
	var st KVMState
	fds, err := ScanFDs(procRoot, pid)
	if err != nil {
		return st, fmt.Errorf("%w: scan fds of pid %d: %w", ErrRefused, pid, err)
	}
	vcpus := map[int]bool{} // dup'ed fds count once
	for _, f := range fds {
		if f.Target == kvmVMTarget {
			st.VM = true
		} else if s, ok := strings.CutPrefix(f.Target, kvmVCPUTargetPf); ok {
			if n, err := strconv.Atoi(s); err == nil && n >= 0 {
				vcpus[n] = true
			}
		}
	}
	st.VCPUs = len(vcpus)
	if !st.VM || st.VCPUs == 0 {
		return st, fmt.Errorf("%w: pid %d has no active KVM VM (vm=%t vcpus=%d)", ErrRefused, pid, st.VM, st.VCPUs)
	}
	return st, nil
}

// KernelIdentity identifies a guest kernel without disclosing its host path.
type KernelIdentity struct {
	Release string `json:"release"`
	SHA256  string `json:"sha256"`
}

var kernelNameRE = regexp.MustCompile(`^(?:vmlinux|vmlinuz|bzImage|Image|kernel)-(\d+\.\d+(?:\.\d+)?(?:[-+.][A-Za-z0-9_+.-]*)?)$`)

// GuestKernelIdentity hashes the image named by the process's -kernel argument.
// Errors never include the image path.
func GuestKernelIdentity(procRoot string, pid int) (KernelIdentity, error) {
	var id KernelIdentity
	args, err := readCmdline(procRoot, pid)
	if err != nil {
		return id, err
	}
	var path string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-kernel" {
			path = args[i+1] // last one wins, as in QEMU
		}
	}
	if path == "" {
		return id, fmt.Errorf("%w: pid %d has no -kernel argument", ErrRefused, pid)
	}
	if !filepath.IsAbs(path) {
		return id, fmt.Errorf("%w: pid %d -kernel argument is not absolute", ErrRefused, pid)
	}
	f, err := os.Open(path)
	if err != nil {
		return id, fmt.Errorf("%w: open guest kernel: %w", ErrRefused, stripPath(err))
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return id, fmt.Errorf("%w: guest kernel is not a regular file", ErrRefused)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return id, fmt.Errorf("%w: read guest kernel: %w", ErrRefused, stripPath(err))
	}
	id.SHA256 = hex.EncodeToString(h.Sum(nil))
	id.Release = bzImageRelease(f)
	if id.Release == "" {
		id.Release = "unknown"
		if m := kernelNameRE.FindStringSubmatch(filepath.Base(path)); m != nil {
			id.Release = m[1]
		}
	}
	return id, nil
}

// stripPath drops the file path carried by *os.PathError.
func stripPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// bzImageRelease returns the release from the x86 boot header, or "".
func bzImageRelease(r io.ReaderAt) string {
	hdr := make([]byte, 0x210)
	if _, err := r.ReadAt(hdr, 0); err != nil || string(hdr[0x202:0x206]) != "HdrS" {
		return ""
	}
	off := binary.LittleEndian.Uint16(hdr[0x20E:])
	if off == 0 {
		return ""
	}
	buf := make([]byte, 256)
	n, _ := r.ReadAt(buf, int64(off)+0x200)
	s, _, ok := bytes.Cut(buf[:n], []byte{0})
	if !ok {
		return ""
	}
	fields := strings.Fields(string(s))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func readCmdline(procRoot string, pid int) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return nil, fmt.Errorf("%w: read cmdline of pid %d: %w", ErrRefused, pid, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: pid %d has an empty cmdline", ErrRefused, pid)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00"), nil
}

// VirtiofsExports is the verified view of what a virtiofsd process can reach.
type VirtiofsExports struct {
	Exports      []string `json:"exports"` // sorted shared directories
	NetNS        string   `json:"netns"`
	PrivateNetNS bool     `json:"private_netns"`
	VsockFDs     int      `json:"vsock_fds"` // sockets not proven non-vsock
	Mounts       []string `json:"mounts"`    // mount points in its namespace
	// RootExport is the export whose host backing (device + filesystem
	// root, resolved through /proc/1/mountinfo) is virtiofsd's "/".
	RootExport string `json:"-"`
}

const readOnlySuffix = ":ro"

const overlayFSType = "overlay"

// ExpectedNestedMount allows one nested mount of the virtiofsd mount
// namespace that is not a bind of an expected export, such as the container
// overlay rootfs Kata mounts in the sandbox shared dir. It is bound to this
// task's exact snapshot set: the overlay's upperdir and workdir must be
// SnapshotDir/Upper/fs and SnapshotDir/Upper/work and its lowerdirs exactly
// SnapshotDir/<id>/fs for Lowers, in order. Any sibling snapshot under the
// same SnapshotDir is refused.
type ExpectedNestedMount struct {
	Point       string   // exact mount point inside virtiofsd's namespace
	FSType      string   // only "overlay" can be confined, so nothing else passes
	SnapshotDir string   // host snapshots directory (containerd overlayfs)
	Upper       string   // snapshot ID holding upperdir (fs) and workdir (work)
	Lowers      []string // snapshot IDs of every lowerdir, top first
}

var snapshotIDRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func validSnapshotID(id string) bool {
	return snapshotIDRE.MatchString(id) && id != "." && id != ".."
}

func (n ExpectedNestedMount) validate() error {
	clean := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
	if !clean(n.Point) || !clean(n.SnapshotDir) {
		return fmt.Errorf("%w: nested mount point and snapshot dir must be clean absolute paths other than the root", ErrRefused)
	}
	if n.FSType != overlayFSType {
		return fmt.Errorf("%w: nested mount fstype must be %q", ErrRefused, overlayFSType)
	}
	if !validSnapshotID(n.Upper) || len(n.Lowers) == 0 {
		return fmt.Errorf("%w: nested mount needs this task's upper snapshot ID and at least one lower snapshot ID", ErrRefused)
	}
	seen := map[string]bool{n.Upper: true}
	for _, id := range n.Lowers {
		if !validSnapshotID(id) || seen[id] {
			return fmt.Errorf("%w: nested mount snapshot IDs must be valid and distinct", ErrRefused)
		}
		seen[id] = true
	}
	return nil
}

// ParseExpectedNestedMount parses POINT=overlay:SNAPSHOTDIR:UPPERID:LOWERID[,LOWERID...].
func ParseExpectedNestedMount(s string) (ExpectedNestedMount, error) {
	const usage = "nested mount must be POINT=overlay:SNAPSHOTDIR:UPPERID:LOWERID[,LOWERID...]"
	point, rest, ok := strings.Cut(s, "=")
	parts := strings.Split(rest, ":")
	if !ok || len(parts) != 4 {
		return ExpectedNestedMount{}, fmt.Errorf("%w: %s", ErrRefused, usage)
	}
	n := ExpectedNestedMount{Point: point, FSType: parts[0], SnapshotDir: parts[1], Upper: parts[2], Lowers: strings.Split(parts[3], ",")}
	if err := n.validate(); err != nil {
		return ExpectedNestedMount{}, err
	}
	return n, nil
}

// VirtiofsOptions refines VerifyVirtiofsExportsWith.
type VirtiofsOptions struct {
	Nested []ExpectedNestedMount
	// ChildUnixTable is child netns C's /proc/net/unix, read inside C
	// (ReadNetNSUnixTable). virtiofsd inherits its vhost-user socket from
	// the shim in C, so that inode is listed there, not in virtiofsd's own
	// private netns.
	ChildUnixTable []byte
	// SocketDomain, if set, returns the address family of fd in pid
	// (pidfd_open + pidfd_getfd + SO_DOMAIN, see PidfdSocketDomain). Every
	// socket fd must then report AF_UNIX; an error refuses.
	SocketDomain func(pid, fd int) (int, error)
}

// VerifyVirtiofsExports requires a sandboxed virtiofsd process to
//   - share exactly the expected directories on its command line;
//   - be in a network namespace other than the host root one (that of pid 1);
//   - hold no AF_VSOCK socket and no /dev/vhost-vsock fd;
//   - be pivoted so that its "/" mount is exactly an expected directory, with
//     every other mount (except proc on /proc) at or beneath one, unless it
//     is listed in nested.
//
// An expected entry ending in ":ro" also requires the mounts of that directory
// to be read-only. Each nested entry must match exactly one mount, at its
// exact point and fstype, whose overlay lowerdir, upperdir and workdir are all
// beneath its snapshot dir; only those mounts are exempt from the export rules
// and may be writable.
func VerifyVirtiofsExports(procRoot string, pid int, expected []string, nested []ExpectedNestedMount) (VirtiofsExports, error) {
	return VerifyVirtiofsExportsWith(procRoot, pid, expected, VirtiofsOptions{Nested: nested})
}

// VerifyVirtiofsExportsWith is VerifyVirtiofsExports with C's unix socket
// table and a direct socket-domain check (see VirtiofsOptions).
func VerifyVirtiofsExportsWith(procRoot string, pid int, expected []string, opts VirtiofsOptions) (VirtiofsExports, error) {
	var out VirtiofsExports
	allow := make(map[string]ExpectedNestedMount, len(opts.Nested))
	for _, n := range opts.Nested {
		if err := n.validate(); err != nil {
			return out, err
		}
		if _, dup := allow[n.Point]; dup {
			return out, fmt.Errorf("%w: nested mount point listed twice", ErrRefused)
		}
		allow[n.Point] = n
	}
	args, err := readCmdline(procRoot, pid)
	if err != nil {
		return out, err
	}
	out.Exports = sharedDirs(args)
	if len(out.Exports) == 0 {
		return out, fmt.Errorf("%w: pid %d names no shared directory", ErrRefused, pid)
	}
	readOnly := map[string]bool{}
	want := make([]string, 0, len(expected))
	for _, e := range expected {
		dir, ro := strings.CutSuffix(e, readOnlySuffix)
		dir = filepath.Clean(dir)
		if !filepath.IsAbs(dir) || dir == "/" {
			return out, fmt.Errorf("%w: expected export must be an absolute directory other than the root", ErrRefused)
		}
		readOnly[dir] = readOnly[dir] || ro
		want = append(want, dir)
	}
	slices.Sort(want)
	want = slices.Compact(want)
	if !slices.Equal(out.Exports, want) {
		return out, fmt.Errorf("%w: pid %d virtiofs exports differ from expected (got %d, want %d)", ErrRefused, pid, len(out.Exports), len(want))
	}

	if out.NetNS, err = NetNSInode(procRoot, pid); err != nil {
		return out, fmt.Errorf("%w: read netns of pid %d: %w", ErrRefused, pid, stripPath(err))
	}
	hostNS, err := NetNSInode(procRoot, 1)
	if err != nil {
		return out, fmt.Errorf("%w: read host netns: %w", ErrRefused, stripPath(err))
	}
	if !strings.HasPrefix(out.NetNS, "net:[") || !strings.HasPrefix(hostNS, "net:[") {
		return out, fmt.Errorf("%w: pid %d has an unrecognized netns link", ErrRefused, pid)
	}
	if out.NetNS == hostNS {
		return out, fmt.Errorf("%w: pid %d is in the host root netns", ErrRefused, pid)
	}
	out.PrivateNetNS = true

	fds, err := ScanFDs(procRoot, pid)
	if err != nil {
		return out, fmt.Errorf("%w: scan fds of pid %d: %w", ErrRefused, pid, stripPath(err))
	}
	if out.VsockFDs, err = possibleVsockFDs(procRoot, pid, fds, opts); err != nil {
		return out, err
	}
	if out.VsockFDs != 0 || HasVhostVsock(fds) {
		return out, fmt.Errorf("%w: pid %d holds a vsock or unidentified socket fd (sockets=%d vhost=%t)", ErrRefused, pid, out.VsockFDs, HasVhostVsock(fds))
	}

	out.Mounts, out.RootExport, err = verifyExportMounts(procRoot, pid, out.Exports, readOnly, allow)
	return out, err
}

// possibleVsockFDs counts socket fds that cannot be proven to be AF_UNIX.
// An fd link carries no address family, and vsock sockets appear in no
// /proc/net table, so each socket inode must be listed in a unix table: the
// process's own netns, C's (opts.ChildUnixTable, where the inherited
// vhost-user socket was made) or the host's (sockets opened before the
// sandbox unshared). With opts.SocketDomain every socket must also report
// AF_UNIX directly. Netlink and other non-unix sockets are refused.
func possibleVsockFDs(procRoot string, pid int, fds []FDInfo, opts VirtiofsOptions) (int, error) {
	known := map[uint64]bool{}
	addTable := func(b []byte) {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) > 6 {
				if n, err := strconv.ParseUint(f[6], 10, 64); err == nil {
					known[n] = true
				}
			}
		}
	}
	for _, p := range []int{pid, 1} {
		b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(p), "net", "unix"))
		if errors.Is(err, os.ErrNotExist) {
			continue // its sockets stay unidentified
		}
		if err != nil {
			return 0, fmt.Errorf("%w: read unix socket table: %w", ErrRefused, stripPath(err))
		}
		addTable(b)
	}
	addTable(opts.ChildUnixTable)
	n := 0
	for _, f := range fds {
		if !strings.HasPrefix(f.Target, "socket:") {
			continue
		}
		if f.SocketInode == 0 || !known[f.SocketInode] {
			n++
			continue
		}
		if opts.SocketDomain != nil {
			d, err := opts.SocketDomain(pid, f.FD)
			if err != nil {
				return 0, fmt.Errorf("%w: socket domain of pid %d fd %d: %w", ErrRefused, pid, f.FD, err)
			}
			if d != afUnix {
				n++
			}
		}
	}
	return n, nil
}

// afUnix is AF_UNIX (1) on Linux.
const afUnix = 1

type mountEntry struct {
	dev, root, point, fstype string
	superOpts                string // still octal-escaped
	ro                       bool
}

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// readMountinfo parses /proc/<pid>/mountinfo, refusing any malformed line.
func readMountinfo(procRoot string, pid int) ([]mountEntry, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "mountinfo"))
	if err != nil {
		return nil, fmt.Errorf("%w: read mountinfo of pid %d: %w", ErrRefused, pid, stripPath(err))
	}
	var out []mountEntry
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		f := strings.Fields(line)
		sep := slices.Index(f, "-")
		if sep < 6 || sep+1 >= len(f) {
			return nil, fmt.Errorf("%w: pid %d has a malformed mountinfo line", ErrRefused, pid)
		}
		opts := strings.Split(f[5], ",")
		ro := slices.Contains(opts, "ro")
		if ro == slices.Contains(opts, "rw") {
			return nil, fmt.Errorf("%w: pid %d has a mount of unknown writability", ErrRefused, pid)
		}
		m := mountEntry{dev: f[2], root: mountEscapes.Replace(f[3]), point: mountEscapes.Replace(f[4]), fstype: f[sep+1], ro: ro}
		if len(f) > sep+3 {
			m.superOpts = f[sep+3]
		}
		out = append(out, m)
	}
	return out, nil
}

// pathWithin reports whether p is dir or beneath it.
func pathWithin(p, dir string) bool {
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// hostSubtree translates a host directory into the device and filesystem
// relative root that mountinfo reports for a bind mount of it.
func hostSubtree(host []mountEntry, dir string) (dev, root string, ok bool) {
	var best mountEntry
	for _, m := range host {
		// Later entries win ties: they are stacked on top.
		if pathWithin(dir, m.point) && len(m.point) >= len(best.point) {
			best = m
		}
	}
	if best.point == "" {
		return "", "", false
	}
	rel, err := filepath.Rel(best.point, dir)
	if err != nil {
		return "", "", false
	}
	return best.dev, filepath.Join(best.root, rel), true
}

// overlayExact reports whether the overlay super options name exactly this
// task's snapshot set: upperdir SnapshotDir/Upper/fs, workdir
// SnapshotDir/Upper/work and lowerdirs SnapshotDir/<id>/fs for Lowers in
// order. Escaped, relative, unclean and sibling-snapshot paths are refused
// rather than interpreted.
func overlayExact(superOpts string, n ExpectedNestedMount) bool {
	layer := func(id, leaf string) string { return filepath.Join(n.SnapshotDir, id, leaf) }
	var lowers, uppers, works []string
	for _, o := range strings.Split(superOpts, ",") {
		key, val, _ := strings.Cut(o, "=")
		var paths []string
		switch key {
		case "lowerdir":
			paths = strings.Split(val, ":")
			lowers = append(lowers, paths...)
		case "lowerdir+":
			paths = []string{val}
			lowers = append(lowers, val)
		case "upperdir":
			paths = []string{val}
			uppers = append(uppers, val)
		case "workdir":
			paths = []string{val}
			works = append(works, val)
		case "datadir+":
			return false // data-only layers are not part of the expected set
		default:
			continue
		}
		for _, p := range paths {
			if strings.Contains(p, `\`) || !filepath.IsAbs(p) || filepath.Clean(p) != p {
				return false
			}
		}
	}
	if len(uppers) != 1 || len(works) != 1 || uppers[0] != layer(n.Upper, "fs") || works[0] != layer(n.Upper, "work") {
		return false
	}
	if len(lowers) != len(n.Lowers) {
		return false
	}
	for i, id := range n.Lowers {
		if lowers[i] != layer(id, "fs") {
			return false
		}
	}
	return true
}

// verifyExportMounts checks every mount of the virtiofsd mount namespace
// against the expected directories and nested allowlist (keyed by mount point)
// and returns the mount points.
//
// virtiofsd's "/" must be exactly one export's host backing: the device and
// filesystem root that /proc/1/mountinfo gives for that export directory
// (for Kata's read-only .../sandboxes/<id>/ro, the host bind mount of
// .../rw), which is returned.
func verifyExportMounts(procRoot string, pid int, exports []string, readOnly map[string]bool, nested map[string]ExpectedNestedMount) (points []string, rootExport string, err error) {
	host, err := readMountinfo(procRoot, 1)
	if err != nil {
		return nil, "", err
	}
	mounts, err := readMountinfo(procRoot, pid)
	if err != nil {
		return nil, "", err
	}
	type subtree struct{ dev, root, dir string }
	want := make([]subtree, 0, len(exports))
	for _, dir := range exports {
		dev, root, ok := hostSubtree(host, dir)
		if !ok || root == "/" {
			return nil, "", fmt.Errorf("%w: an expected export is not a subtree of a host mount", ErrRefused)
		}
		want = append(want, subtree{dev, root, dir})
	}

	mounted := map[string]bool{}
	roots := 0
	found := map[string]bool{}
	for _, m := range mounts {
		points = append(points, m.point)
		if m.point == "/proc" && m.fstype == "proc" && m.root == "/" {
			continue
		}
		// A listed point is judged only by its entry; "/" is never listed.
		if n, ok := nested[m.point]; ok {
			if found[m.point] {
				return points, "", fmt.Errorf("%w: pid %d has stacked mounts at an expected nested mount point", ErrRefused, pid)
			}
			if m.fstype != n.FSType || m.root != "/" || !overlayExact(m.superOpts, n) {
				return points, "", fmt.Errorf("%w: pid %d has a nested mount that differs from the expected one (writable=%t)", ErrRefused, pid, !m.ro)
			}
			found[m.point] = true
			continue
		}
		isRoot := m.point == "/"
		if isRoot {
			roots++
		}
		allowed := false
		rootMatches := 0
		for _, w := range want {
			exact := m.dev == w.dev && m.root == w.root
			if !exact && (isRoot || m.dev != w.dev || !pathWithin(m.root, w.root)) {
				continue
			}
			if readOnly[w.dir] && !m.ro {
				return points, "", fmt.Errorf("%w: pid %d has a writable mount of a read-only export", ErrRefused, pid)
			}
			allowed = true
			if exact {
				mounted[w.dir] = true
				if isRoot {
					rootMatches++
					rootExport = w.dir
				}
			}
		}
		if isRoot && rootMatches > 1 {
			return points, "", fmt.Errorf("%w: pid %d root mount matches %d exports' backing, want exactly 1", ErrRefused, pid, rootMatches)
		}
		if !allowed {
			kind := "nested"
			if isRoot {
				kind = "root"
			}
			return points, "", fmt.Errorf("%w: pid %d has a %s mount outside the expected exports (writable=%t)", ErrRefused, pid, kind, !m.ro)
		}
	}
	if roots != 1 {
		return points, "", fmt.Errorf("%w: pid %d has %d root mounts, want 1", ErrRefused, pid, roots)
	}
	if len(mounted) != len(exports) {
		return points, "", fmt.Errorf("%w: pid %d has an export that is not mounted", ErrRefused, pid)
	}
	if len(found) != len(nested) {
		return points, "", fmt.Errorf("%w: pid %d is missing an expected nested mount", ErrRefused, pid)
	}
	if rootExport == "" {
		return points, "", fmt.Errorf("%w: pid %d root mount is not an export's host backing", ErrRefused, pid)
	}
	return points, rootExport, nil
}

// sharedDirs returns the sorted, de-duplicated shared directories in args.
func sharedDirs(args []string) []string {
	var dirs []string
	add := func(d string) {
		if d != "" {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	opts := func(s string) {
		for _, o := range strings.Split(s, ",") {
			if d, ok := strings.CutPrefix(o, "source="); ok {
				add(d)
			}
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "--shared-dir" || a == "-o") && i+1 < len(args):
			i++
			if a == "-o" {
				opts(args[i])
			} else {
				add(args[i])
			}
		case strings.HasPrefix(a, "--shared-dir="):
			add(strings.TrimPrefix(a, "--shared-dir="))
		case strings.HasPrefix(a, "-o"):
			opts(a[2:])
		}
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// ParseGuestIPLinks returns the interface names in `ip -o link` output.
func ParseGuestIPLinks(out string) ([]string, error) {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || !strings.HasSuffix(f[0], ":") || !strings.HasSuffix(f[1], ":") {
			return nil, fmt.Errorf("%w: unrecognized ip link line %q", ErrRefused, line)
		}
		if _, err := strconv.Atoi(strings.TrimSuffix(f[0], ":")); err != nil {
			return nil, fmt.Errorf("%w: unrecognized ip link line %q", ErrRefused, line)
		}
		name, _, _ := strings.Cut(strings.TrimSuffix(f[1], ":"), "@")
		if name == "" {
			return nil, fmt.Errorf("%w: unnamed interface in %q", ErrRefused, line)
		}
		names = append(names, name)
	}
	return names, nil
}

// ParseGuestRoutes returns the non-empty lines of `ip route` output.
func ParseGuestRoutes(out string) ([]string, error) {
	var routes []string
	for _, line := range strings.Split(out, "\n") {
		if l := strings.TrimSpace(line); l != "" {
			routes = append(routes, l)
		}
	}
	return routes, nil
}

// VerifyGuestNetwork requires captured `ip -o link` output listing only lo and
// captured `ip -o route` output with no routes. A nil capture is refused:
// missing is not the same as verified empty.
func VerifyGuestNetwork(links *string, routes *string) error {
	if links == nil || routes == nil {
		return fmt.Errorf("%w: guest links or routes not captured", ErrRefused)
	}
	names, err := ParseGuestIPLinks(*links)
	if err != nil {
		return err
	}
	if !slices.Equal(names, []string{"lo"}) {
		return fmt.Errorf("%w: guest interfaces %q, want only lo", ErrRefused, names)
	}
	lines, err := ParseGuestRoutes(*routes)
	if err != nil {
		return err
	}
	for _, l := range lines {
		if !loopbackTableRoute(l) {
			return fmt.Errorf("%w: guest route %q", ErrRefused, l)
		}
	}
	return nil
}

// loopbackTableRoute matches local/broadcast table entries that stay on lo.
func loopbackTableRoute(line string) bool {
	f := strings.Fields(line)
	if len(f) < 2 || (f[0] != "local" && f[0] != "broadcast") {
		return false
	}
	if i := slices.Index(f, "dev"); i >= 0 {
		return i+1 < len(f) && f[i+1] == "lo"
	}
	return strings.HasPrefix(f[1], "127.")
}
