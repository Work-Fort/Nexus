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

// VirtiofsExports is the sorted set of directories virtiofsd shares.
type VirtiofsExports struct {
	Exports []string `json:"exports"`
}

// VerifyVirtiofsExports requires the shared directories of a virtiofsd process
// to equal expected exactly, and each to be mounted in its mount namespace.
func VerifyVirtiofsExports(procRoot string, pid int, expected []string) (VirtiofsExports, error) {
	var out VirtiofsExports
	args, err := readCmdline(procRoot, pid)
	if err != nil {
		return out, err
	}
	out.Exports = sharedDirs(args)
	if len(out.Exports) == 0 {
		return out, fmt.Errorf("%w: pid %d names no shared directory", ErrRefused, pid)
	}
	want := make([]string, 0, len(expected))
	for _, e := range expected {
		want = append(want, filepath.Clean(e))
	}
	slices.Sort(want)
	if !slices.Equal(out.Exports, slices.Compact(want)) {
		return out, fmt.Errorf("%w: pid %d virtiofs exports differ from expected (got %d, want %d)", ErrRefused, pid, len(out.Exports), len(want))
	}
	mi, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "mountinfo"))
	if err != nil {
		return out, fmt.Errorf("%w: read mountinfo of pid %d: %w", ErrRefused, pid, err)
	}
	for _, dir := range out.Exports {
		if !exportMounted(string(mi), dir) {
			return out, fmt.Errorf("%w: pid %d has an export that is not mounted", ErrRefused, pid)
		}
	}
	return out, nil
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

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// exportMounted reports whether dir is a mount point, or whether the process
// root was pivoted onto it: the "/" mount then has a source subtree (field 4)
// that is a trailing part of dir. An ordinary "/" mount does not count.
func exportMounted(mountinfo, dir string) bool {
	for _, line := range strings.Split(mountinfo, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		root, point := mountEscapes.Replace(f[3]), mountEscapes.Replace(f[4])
		if point == dir || (point == "/" && root != "/" && strings.HasSuffix(dir, root)) {
			return true
		}
	}
	return false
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
