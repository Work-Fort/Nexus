package service_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func (s *stubDisk) setMounted(path string, mounted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unmounted == nil {
		s.unmounted = map[string]bool{}
	}
	if mounted {
		delete(s.unmounted, path)
	} else {
		s.unmounted[path] = true
	}
}

// scannedRoots is every root path a scan was asked for, in order.
func (s *stubDisk) scannedRoots() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.roots)
}

// withColdRoot adds a model root that lives on the cold volume, and restarts the watcher
// over it.
func withColdRoot(e *env) {
	e.cfg.Policy.Disk.Roots = append(e.cfg.Policy.Disk.Roots, domain.DiskRoot{Name: "cold-models", Path: "/mnt/cold/models", Volume: "cold"})
	e.build()
}

// A volume that is not mounted has the status not_mounted and no numbers, raises no
// warning, and its model roots are not scanned; a root without a volume still is. When it is
// mounted again the next poll shows it and its roots are scanned.
func TestDiskVolumeNotMounted(t *testing.T) {
	t.Parallel()
	e, st, _, _ := diskEnv(t)
	withColdRoot(e)
	st.setFree("/mnt/cold", 10) // far below its minimum: but it is not there
	st.setMounted("/mnt/cold", false)
	stop := e.start()
	defer stop()
	waitFor(t, "the status", func() bool { d := e.disk(); return d.ReadAt != nil && d.Scan.At != nil })
	d := e.disk()
	cold := d.Volumes[1]
	if cold.Name != "cold" || cold.Status != domain.VolumeNotMounted || cold.FreeBytes != 0 || cold.SizeBytes != 0 || cold.Error != "" || cold.MinFreeGiB != 100 {
		t.Errorf("cold: %+v", cold)
	}
	if d.Volumes[0].Status != domain.VolumeLow {
		t.Errorf("root: %+v", d.Volumes[0])
	}
	if r := d.Roots[0]; r.NotMounted || r.Volume != "" {
		t.Errorf("a root without a volume: %+v", r)
	}
	if r := d.Roots[1]; !r.NotMounted || r.Volume != "cold" || r.Error != "" || len(r.Models) != 0 {
		t.Errorf("the root on cold: %+v", r)
	}
	for _, roots := range st.scannedRoots() {
		if !slices.Equal(roots, []string{"/models"}) {
			t.Errorf("a scan was asked for %v while cold is not mounted", roots)
		}
	}
	// the queue's lines carry the status, with no free space
	q, err := e.svc.Queue(t.Context())
	if err != nil || len(q.Disk) != 2 || q.Disk[1].Status != domain.VolumeNotMounted || q.Disk[1].FreeBytes != 0 {
		t.Errorf("queue lines: %+v %v", q.Disk, err)
	}
	settle(t, st)
	for _, ti := range lowPosts(e) {
		if strings.Contains(ti, "cold") {
			t.Errorf("a warning for a volume that is not mounted: %s", ti)
		}
	}
	// mounted again: back on the next poll, and its root is scanned at once
	st.setFree("/mnt/cold", 500)
	st.setMounted("/mnt/cold", true)
	waitFor(t, "cold back", func() bool { return e.disk().Volumes[1].Status == domain.VolumeOK })
	if got := e.disk().Volumes[1]; got.FreeBytes != 500*domain.GiB {
		t.Errorf("cold after the mount: %+v", got)
	}
	waitFor(t, "its root scanned", func() bool {
		for _, roots := range st.scannedRoots() {
			if slices.Equal(roots, []string{"/models", "/mnt/cold/models"}) {
				return true
			}
		}
		return false
	})
	waitFor(t, "the root shown", func() bool { return !e.disk().Roots[1].NotMounted })
	// and it can go away again
	st.setMounted("/mnt/cold", false)
	waitFor(t, "cold gone", func() bool { return e.disk().Volumes[1].Status == domain.VolumeNotMounted })
	waitFor(t, "the root hidden", func() bool { return e.disk().Roots[1].NotMounted })
}

// A step that declares a volume that is not mounted is refused with disk_unavailable.
func TestDiskGuardUnavailable(t *testing.T) {
	t.Parallel()
	e, st, _, rec := diskEnv(t)
	st.setMounted("/mnt/cold", false)
	e.submit(e.diskJob("j", "", `{"volume":"cold","expect_gib":1}`))
	e.runAll()
	j := e.job("j")
	if j.State != domain.JobFailed || j.Error != domain.CodeDiskUnavailable || j.Run.ErrorDetail != "cold: not mounted at /mnt/cold" || len(e.ran()) != 0 {
		t.Errorf("job %s %q %q ran %v", j.State, j.Error, j.Run.ErrorDetail, e.ran())
	}
	if rec.got() != 0 {
		t.Errorf("a volume that is not mounted counted as a low refusal: %d", rec.got())
	}
	// mounted again: the same job runs
	st.setMounted("/mnt/cold", true)
	e.submit(e.diskJob("k", "", `{"volume":"cold","expect_gib":1}`))
	e.runAll()
	if k := e.job("k"); k.State != domain.JobDone {
		t.Errorf("after the mount: %s %q", k.State, k.Error)
	}
}
