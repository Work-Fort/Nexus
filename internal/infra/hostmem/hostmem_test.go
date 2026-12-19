// SPDX-License-Identifier: Apache-2.0

package hostmem

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMeminfo(t *testing.T) {
	in := "MemTotal:       16384000 kB\nMemFree:         1000 kB\nMemAvailable:    8192000 kB\n"
	info, err := ParseMeminfo(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if info.MemTotalBytes != 16384000*1024 || info.MemAvailableBytes != 8192000*1024 {
		t.Fatalf("got %+v", info)
	}
	if _, err := ParseMeminfo(strings.NewReader("MemTotal: 1 kB\n")); err == nil {
		t.Fatal("missing MemAvailable accepted")
	}
	if _, err := ParseMeminfo(strings.NewReader("MemTotal: x kB\nMemAvailable: 1 kB\n")); err == nil {
		t.Fatal("bad number accepted")
	}
}

func TestProbe(t *testing.T) {
	dir := t.TempDir()
	p := &Probe{ShmPath: dir, MeminfoPath: filepath.Join(dir, "missing")}
	shm, err := p.Shm(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if shm.TotalBytes == 0 || shm.AvailableBytes > shm.TotalBytes {
		t.Fatalf("shm = %+v", shm)
	}
	if _, err := p.HostMem(context.Background()); err == nil {
		t.Fatal("missing meminfo accepted")
	}
	p.ShmPath = filepath.Join(dir, "missing")
	if _, err := p.Shm(context.Background()); err == nil {
		t.Fatal("missing shm accepted")
	}
}
