// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeShm struct {
	shm    domain.ShmInfo
	shmErr error
	mem    domain.HostMemInfo
	memErr error
}

func (f fakeShm) Shm(context.Context) (domain.ShmInfo, error)         { return f.shm, f.shmErr }
func (f fakeShm) HostMem(context.Context) (domain.HostMemInfo, error) { return f.mem, f.memErr }

func shmOf(total, avail uint64) fakeShm {
	return fakeShm{shm: domain.ShmInfo{TotalBytes: total, AvailableBytes: avail, UsedBytes: total - avail}}
}

func TestShmSpaceCheck(t *testing.T) {
	const total = 64 * gib // warn below 4 GiB (15% = 9.6 GiB), critical below 1 GiB (5% = 3.2 GiB)
	committed := func(n uint64) func(context.Context) (uint64, error) {
		return func(context.Context) (uint64, error) { return n, nil }
	}
	tests := []struct {
		name      string
		probe     domain.HostMemoryProbe
		committed func(context.Context) (uint64, error)
		want      HealthStatus
		msg       string
	}{
		{name: "healthy", probe: shmOf(total, 32*gib), want: StatusHealthy, msg: "free"},
		{name: "low", probe: shmOf(total, 3*gib), want: StatusDegraded, msg: "low"},
		{name: "critical", probe: shmOf(total, gib/2), want: StatusUnhealthy, msg: "critically low"},
		{name: "overcommit", probe: shmOf(total, 32*gib), committed: committed(80 * gib), want: StatusDegraded, msg: "more than /dev/shm holds"},
		{name: "overcommit and critical", probe: shmOf(total, gib/2), committed: committed(80 * gib), want: StatusUnhealthy, msg: "more than /dev/shm holds"},
		{name: "within capacity", probe: shmOf(total, 32*gib), committed: committed(60 * gib), want: StatusHealthy},
		{name: "committed unreadable", probe: shmOf(total, 32*gib),
			committed: func(context.Context) (uint64, error) { return 0, errors.New("down") }, want: StatusHealthy},
		{name: "small shm uses percentage", probe: shmOf(8*gib, gib), want: StatusDegraded, msg: "low"},
		{name: "missing", probe: fakeShm{shmErr: errors.New("statfs /dev/shm: no such file or directory")}, want: StatusDegraded, msg: "unavailable"},
		{name: "zero size", probe: shmOf(0, 0), want: StatusDegraded, msg: "size 0"},
		{name: "no probe", probe: nil, want: StatusHealthy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewShmSpaceCheck(tt.probe, time.Second, DefaultShmThresholds())
			if tt.committed != nil {
				c.SetKataMemory(tt.committed)
			}
			r := c.Check(context.Background())
			if r.Status != tt.want || !strings.Contains(r.Message, tt.msg) {
				t.Fatalf("got %s %q, want %s containing %q", r.Status, r.Message, tt.want, tt.msg)
			}
		})
	}
	if n := NewShmSpaceCheck(nil, time.Second, ShmThresholds{}).Name(); n != "shm-space" {
		t.Fatalf("name = %q", n)
	}
}

func TestShmDegradedDoesNotBlockRuntimes(t *testing.T) {
	h := NewHealthService(NewShmSpaceCheck(shmOf(64*gib, gib/2), time.Hour, DefaultShmThresholds()))
	h.Start(context.Background())
	t.Cleanup(h.Stop)
	if st := h.Status().Checks["shm-space"].Status; st != StatusUnhealthy {
		t.Fatalf("shm-space = %s", st)
	}
	if err := h.RuntimeHealthy("io.containerd.runc.v2"); err != nil {
		t.Fatalf("runc blocked: %v", err)
	}
}

func TestParseHeadroomSize(t *testing.T) {
	for in, want := range map[string]int64{"auto": HeadroomAuto, "0": 0, "": 0, "2Gi": 2 << 30, "512Mi": 512 << 20} {
		got, err := ParseHeadroomSize(in, true)
		if err != nil || got != want {
			t.Errorf("ParseHeadroomSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseHeadroomSize("auto", false); err == nil {
		t.Error("auto accepted without allowAuto")
	}
	if _, err := ParseHeadroomSize("lots", true); err == nil {
		t.Error("garbage accepted")
	}
}

func TestMinShmFree(t *testing.T) {
	c := HeadroomConfig{MinShmFreeBytes: HeadroomAuto}
	if got := c.minShmFree(64 * gib); got != 2*gib {
		t.Errorf("auto on 64 GiB = %d", got)
	}
	if got := c.minShmFree(10 * gib); got != gib {
		t.Errorf("auto on 10 GiB = %d", got)
	}
	if got := (HeadroomConfig{}).minShmFree(64 * gib); got != 0 {
		t.Errorf("disabled = %d", got)
	}
	if got := (HeadroomConfig{MinShmFreeBytes: 5}).minShmFree(64 * gib); got != 5 {
		t.Errorf("explicit = %d", got)
	}
}
