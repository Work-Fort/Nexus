// SPDX-License-Identifier: Apache-2.0

// Package hostmem reads the host's /dev/shm and RAM headroom.
package hostmem

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Default paths of the shared-memory filesystem and the kernel's memory report.
const (
	DefaultShmPath     = "/dev/shm"
	DefaultMeminfoPath = "/proc/meminfo"
)

// Probe implements domain.HostMemoryProbe with statfs and /proc/meminfo.
type Probe struct {
	ShmPath     string
	MeminfoPath string
}

// New returns a probe of the default paths.
func New() *Probe { return &Probe{ShmPath: DefaultShmPath, MeminfoPath: DefaultMeminfoPath} }

var _ domain.HostMemoryProbe = (*Probe)(nil)

// Shm returns the size of the shared-memory filesystem.
func (p *Probe) Shm(context.Context) (domain.ShmInfo, error) {
	path := p.ShmPath
	if path == "" {
		path = DefaultShmPath
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return domain.ShmInfo{}, fmt.Errorf("statfs %s: %w", path, err)
	}
	bs := uint64(st.Bsize)
	total := st.Blocks * bs
	free := st.Bfree * bs
	info := domain.ShmInfo{TotalBytes: total, AvailableBytes: st.Bavail * bs}
	if total > free {
		info.UsedBytes = total - free
	}
	return info, nil
}

// HostMem returns the host's total and available RAM.
func (p *Probe) HostMem(context.Context) (domain.HostMemInfo, error) {
	path := p.MeminfoPath
	if path == "" {
		path = DefaultMeminfoPath
	}
	f, err := os.Open(path)
	if err != nil {
		return domain.HostMemInfo{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := ParseMeminfo(f)
	if err != nil {
		return domain.HostMemInfo{}, fmt.Errorf("%s: %w", path, err)
	}
	return info, nil
}

// ParseMeminfo reads MemTotal and MemAvailable from /proc/meminfo content.
func ParseMeminfo(r io.Reader) (domain.HostMemInfo, error) {
	var info domain.HostMemInfo
	var haveTotal, haveAvail bool
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok || (key != "MemTotal" && key != "MemAvailable") {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return info, fmt.Errorf("%s: no value", key)
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return info, fmt.Errorf("%s: %w", key, err)
		}
		if len(fields) > 1 && strings.EqualFold(fields[1], "kB") {
			n *= 1024
		}
		switch key {
		case "MemTotal":
			info.MemTotalBytes, haveTotal = n, true
		case "MemAvailable":
			info.MemAvailableBytes, haveAvail = n, true
		}
	}
	if err := sc.Err(); err != nil {
		return info, err
	}
	if !haveTotal || !haveAvail {
		return info, fmt.Errorf("MemTotal or MemAvailable missing")
	}
	return info, nil
}
