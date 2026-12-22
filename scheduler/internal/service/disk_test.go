package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// stubDisk is the disk port with numbers a test sets: free space by path, the scan result,
// a gate that holds a scan, and counters.
type stubDisk struct {
	mu        sync.Mutex
	free      map[string]int64
	unreadble map[string]bool
	unmounted map[string]bool // paths that are not mount points
	scanRes   []domain.ModelRootScan
	scanErr   error
	gate      chan struct{} // while non-nil, a scan waits for it to close
	frees     int
	scans     int
	scanning  int
	maxScans  int // the most scans seen running at once
	roots     [][]string
}

func (s *stubDisk) Free(_ context.Context, paths []string) ([]domain.VolumeFree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frees++
	out := make([]domain.VolumeFree, len(paths))
	for i, p := range paths {
		if s.unmounted[p] {
			out[i] = domain.VolumeFree{Path: p, NotMounted: true}
			continue
		}
		if s.unreadble[p] {
			out[i] = domain.VolumeFree{Path: p, Error: "unreadable"}
			continue
		}
		out[i] = domain.VolumeFree{Path: p, SizeBytes: 2000 * domain.GiB, UsedBytes: 2000*domain.GiB - s.free[p], FreeBytes: s.free[p]}
	}
	return out, nil
}

func (s *stubDisk) Scan(ctx context.Context, roots []string) ([]domain.ModelRootScan, error) {
	s.mu.Lock()
	s.scans++
	s.scanning++
	s.maxScans = max(s.maxScans, s.scanning)
	s.roots = append(s.roots, roots)
	gate := s.gate
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.scanning--; s.mu.Unlock() }()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scanErr != nil {
		return nil, s.scanErr
	}
	out := make([]domain.ModelRootScan, len(roots))
	for i, r := range roots {
		out[i] = domain.ModelRootScan{Path: r, Models: []domain.ModelScan{}, Partials: domain.Partials{Largest: []domain.PartialFile{}}}
		if i < len(s.scanRes) {
			out[i] = s.scanRes[i]
			out[i].Path = r
		}
	}
	return out, nil
}

func (s *stubDisk) setFree(path string, gib float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free[path] = int64(gib * float64(domain.GiB))
}

func (s *stubDisk) count() (frees, scans int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frees, s.scans
}

// diskMachine is the fake machine with the disk port replaced by the stub.
type diskMachine struct {
	domain.Machine
	d *stubDisk
}

func (m diskMachine) Free(ctx context.Context, p []string) ([]domain.VolumeFree, error) {
	return m.d.Free(ctx, p)
}
func (m diskMachine) Scan(ctx context.Context, r []string) ([]domain.ModelRootScan, error) {
	return m.d.Scan(ctx, r)
}

type refusals struct {
	domain.NoRecorder
	mu sync.Mutex
	n  int
}

func (r *refusals) DiskLowRefusal() { r.mu.Lock(); r.n++; r.mu.Unlock() }
func (r *refusals) got() int        { r.mu.Lock(); defer r.mu.Unlock(); return r.n }

// diskEnv is a queue that watches a root volume (minimum 60 GiB, 44 GiB free) and a cold
// one (minimum 100 GiB), and one model root, with a clock the test moves.
func diskEnv(t *testing.T) (*env, *stubDisk, *stallClock, *refusals) {
	t.Helper()
	e := newEnv(t)
	st := &stubDisk{free: map[string]int64{}, unreadble: map[string]bool{}}
	st.setFree("/", 44)
	st.setFree("/mnt/cold", 500)
	clk := &stallClock{t: time.Now()}
	rec := &refusals{}
	e.mach = diskMachine{Machine: e.mach, d: st}
	e.cfg.Now = clk.Now
	e.cfg.Policy.Disk = domain.DiskSettings{
		Volumes:     []domain.DiskVolume{{Name: "root", Path: "/", MinFreeGiB: 60}, {Name: "cold", Path: "/mnt/cold", MinFreeGiB: 100}},
		Roots:       []domain.DiskRoot{{Name: "models", Path: "/models"}},
		ScanMinutes: 15,
	}
	e.rec = rec
	e.build()
	return e, st, clk, rec
}

// start runs the runner until the returned stop is called.
func (e *env) start() (stop func()) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	e.t.Cleanup(stop)
	return stop
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// settle waits for two more free-space readings: whatever the watcher was going to do
// with the state it had has been done.
func settle(t *testing.T, st *stubDisk) {
	t.Helper()
	f0, _ := st.count()
	waitFor(t, "two more readings", func() bool { f, _ := st.count(); return f >= f0+2 })
}

func (e *env) disk() *domain.DiskStatus {
	e.t.Helper()
	d, err := e.svc.Disk(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func lowPosts(e *env) []string {
	var out []string
	for _, ti := range e.note.titles() {
		if strings.Contains(ti, "disk low") {
			out = append(out, ti)
		}
	}
	return out
}

// Free space is read on the poll and cached; the status carries each volume's size, used,
// free, minimum and status, and the queue status the compact lines.
func TestDiskStatusFromTheCache(t *testing.T) {
	t.Parallel()
	e, st, _, _ := diskEnv(t)
	if d := e.disk(); !d.Enabled || len(d.Volumes) != 2 || d.Volumes[0].Status != domain.VolumeUnknown || d.ReadAt != nil || d.Scan.At != nil {
		t.Fatalf("before the first reading: %+v", d)
	}
	e.start()
	waitFor(t, "the first reading and scan", func() bool { d := e.disk(); return d.ReadAt != nil && d.Scan.At != nil })
	d := e.disk()
	root, cold := d.Volumes[0], d.Volumes[1]
	if root.Name != "root" || root.Path != "/" || root.Status != domain.VolumeLow || root.FreeBytes != 44*domain.GiB || root.MinFreeBytes != 60*domain.GiB ||
		root.SizeBytes != 2000*domain.GiB || root.UsedBytes != 1956*domain.GiB || root.MinFreeGiB != 60 {
		t.Errorf("root: %+v", root)
	}
	if cold.Status != domain.VolumeOK || cold.FreeBytes != 500*domain.GiB {
		t.Errorf("cold: %+v", cold)
	}
	if len(d.Roots) != 1 || d.Roots[0].Name != "models" || d.Roots[0].Path != "/models" || d.ScanMinutes != 15 {
		t.Errorf("roots: %+v", d.Roots)
	}
	q, err := e.svc.Queue(context.Background())
	if err != nil || len(q.Disk) != 2 || q.Disk[0].Name != "root" || q.Disk[0].Status != domain.VolumeLow || q.Disk[1].Status != domain.VolumeOK {
		t.Errorf("queue disk lines: %+v %v", q.Disk, err)
	}
	// the reading follows the machine
	st.setFree("/", 61)
	waitFor(t, "root ok", func() bool { return e.disk().Volumes[0].Status == domain.VolumeOK })
	// a volume the machine cannot read is unknown, with no numbers
	st.mu.Lock()
	st.unreadble["/mnt/cold"] = true
	st.mu.Unlock()
	waitFor(t, "cold unknown", func() bool { return e.disk().Volumes[1].Status == domain.VolumeUnknown })
	if v := e.disk().Volumes[1]; v.FreeBytes != 0 || v.Error == "" {
		t.Errorf("unknown volume: %+v", v)
	}
}

// A daemon that watches nothing says so, and refuses a rescan.
func TestDiskOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d, err := e.svc.Disk(context.Background())
	if err != nil || d.Enabled || len(d.Volumes) != 0 || d.Roots == nil {
		t.Errorf("status: %+v %v", d, err)
	}
	if err := e.svc.DiskRescan(context.Background()); !errors.Is(err, domain.ErrDiskOff) {
		t.Errorf("rescan: %v", err)
	}
	if q, _ := e.svc.Queue(context.Background()); len(q.Disk) != 0 {
		t.Errorf("queue lines: %+v", q.Disk)
	}
}

// The scan runs once at the start, then every scan_minutes by the clock (not by the poll),
// and on demand; two never run at once, and a rescan during a scan is refused.
func TestDiskScanIntervalAndRescan(t *testing.T) {
	t.Parallel()
	e, st, clk, _ := diskEnv(t)
	st.scanRes = []domain.ModelRootScan{{TotalBytes: 700 * domain.GiB, Models: []domain.ModelScan{{Name: "Qwen3.5-27B-Instruct", Bytes: 54 * domain.GiB}}}}
	e.start()
	waitFor(t, "the first scan", func() bool { _, n := st.count(); return n == 1 })
	waitFor(t, "its result", func() bool { return e.disk().Scan.At != nil && !e.disk().Scan.Scanning })
	if d := e.disk(); len(d.Roots[0].Models) != 1 || d.Roots[0].TotalBytes != 700*domain.GiB || d.Scan.Error != "" {
		t.Errorf("result: %+v", d.Roots[0])
	}
	if st.roots[0][0] != "/models" {
		t.Errorf("scanned %v", st.roots)
	}
	// 14 minutes later nothing is due, however often the poll runs
	clk.Add(14 * time.Minute)
	settle(t, st)
	if _, n := st.count(); n != 1 {
		t.Fatalf("a scan ran after 14 minutes: %d", n)
	}
	clk.Add(1 * time.Minute)
	waitFor(t, "the scan at 15 minutes", func() bool { _, n := st.count(); return n == 2 })
	waitFor(t, "it ends", func() bool { return !e.disk().Scan.Scanning })
	settle(t, st)
	if _, n := st.count(); n != 2 {
		t.Fatalf("a scan ran again at once: %d", n)
	}

	// on demand: held, a second is refused, the scan never doubles
	gate := make(chan struct{})
	st.mu.Lock()
	st.gate = gate
	st.mu.Unlock()
	if err := e.svc.DiskRescan(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the held scan", func() bool { _, n := st.count(); return n == 3 })
	if !e.disk().Scan.Scanning {
		t.Error("the status does not say scanning")
	}
	for i := 0; i < 3; i++ {
		if err := e.svc.DiskRescan(context.Background()); !errors.Is(err, domain.ErrAlreadyScanning) {
			t.Errorf("rescan during a scan: %v", err)
		}
	}
	clk.Add(30 * time.Minute) // due by the clock too, but one is running
	settle(t, st)
	if _, n := st.count(); n != 3 {
		t.Errorf("a scan started beside the running one: %d", n)
	}
	// the free-space reading goes on while the scan runs
	st.setFree("/", 90)
	waitFor(t, "a reading during the scan", func() bool { return e.disk().Volumes[0].FreeBytes == 90*domain.GiB })
	close(gate)
	waitFor(t, "the scan ends", func() bool { return !e.disk().Scan.Scanning })
	st.mu.Lock()
	most := st.maxScans
	st.gate = nil
	st.mu.Unlock()
	if most != 1 {
		t.Errorf("%d scans ran at once", most)
	}
	if err := e.svc.DiskRescan(context.Background()); err != nil {
		t.Errorf("a rescan after the scan ended: %v", err)
	}
}

// A failed scan keeps the earlier result and says why; the next one is due after the interval.
func TestDiskScanFailureKeepsTheLastResult(t *testing.T) {
	t.Parallel()
	e, st, clk, _ := diskEnv(t)
	st.scanRes = []domain.ModelRootScan{{TotalBytes: 5 * domain.GiB, Models: []domain.ModelScan{{Name: "m", Bytes: 5 * domain.GiB}}}}
	e.start()
	waitFor(t, "the scan", func() bool { return e.disk().Scan.At != nil })
	st.mu.Lock()
	st.scanErr = errors.New("test machine command failed (timeout)")
	st.mu.Unlock()
	if err := e.svc.DiskRescan(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the failed scan", func() bool { return e.disk().Scan.Error != "" })
	d := e.disk()
	if !strings.Contains(d.Scan.Error, "timeout") || len(d.Roots[0].Models) != 1 {
		t.Errorf("after a failed scan: %+v", d)
	}
	_, n := st.count()
	clk.Add(10 * time.Minute)
	settle(t, st)
	if _, m := st.count(); m != n {
		t.Errorf("retried before the interval: %d -> %d", n, m)
	}
}

// The last scan is kept in the store: a new daemon shows it before it has scanned.
func TestDiskScanSurvivesARestart(t *testing.T) {
	t.Parallel()
	e, st, _, _ := diskEnv(t)
	st.scanRes = []domain.ModelRootScan{{TotalBytes: 9 * domain.GiB, Models: []domain.ModelScan{{Name: "kept", Bytes: 9 * domain.GiB}}}}
	stop := e.start()
	waitFor(t, "the scan", func() bool { return e.disk().Scan.At != nil && !e.disk().Scan.Scanning })
	at := *e.disk().Scan.At
	// the scan shows before it is stored; a stop in between would drop it
	waitFor(t, "the scan to be stored", func() bool {
		_, ok, _ := e.store.GetSetting(context.Background(), "disk_scan")
		return ok
	})
	stop()
	e.build()
	d := e.disk()
	if d.Scan.At == nil || !d.Scan.At.Equal(at) || len(d.Roots[0].Models) != 1 || d.Roots[0].Models[0].Name != "kept" {
		t.Errorf("after a restart: %+v", d)
	}
	// and it is not due again at once
	_, n := st.count()
	e.start()
	settle(t, st)
	if _, m := st.count(); m != n {
		t.Errorf("scanned again right after the restart: %d -> %d", n, m)
	}
}

// One warning when a volume falls below its minimum; none while it stays low; one more only
// after it has recovered to the minimum and fallen again. An unreadable reading changes
// nothing, and a restart of the daemon does not repeat the warning.
func TestDiskLowWarningHysteresis(t *testing.T) {
	t.Parallel()
	e, st, _, _ := diskEnv(t)
	stop := e.start()
	waitFor(t, "the warning", func() bool { return len(lowPosts(e)) == 1 })
	want := "nexus disk low: root 44 GiB free, minimum 60 GiB"
	if got := lowPosts(e)[0]; got != want {
		t.Errorf("title %q, want %q", got, want)
	}
	for _, n := range e.note.all() {
		if strings.Contains(n.Title, "disk low") {
			if n.Priority != 4 || n.Topic != "test-topic" || n.Body["volume"] != "root" {
				t.Errorf("post: %+v", n)
			}
		}
	}
	settle(t, st)
	st.setFree("/", 30) // lower, still low: no second warning
	settle(t, st)
	if n := len(lowPosts(e)); n != 1 {
		t.Fatalf("%d warnings while it stayed low", n)
	}
	// unreadable, then low again: still one
	st.mu.Lock()
	st.unreadble["/"] = true
	st.mu.Unlock()
	waitFor(t, "unknown", func() bool { return e.disk().Volumes[0].Status == domain.VolumeUnknown })
	st.mu.Lock()
	delete(st.unreadble, "/")
	st.mu.Unlock()
	waitFor(t, "low again", func() bool { return e.disk().Volumes[0].Status == domain.VolumeLow })
	settle(t, st)
	if n := len(lowPosts(e)); n != 1 {
		t.Fatalf("%d warnings after an unreadable reading", n)
	}
	// a restart does not repeat it
	stop()
	e.build()
	stop = e.start()
	waitFor(t, "a reading after the restart", func() bool { return e.disk().ReadAt != nil })
	settle(t, st)
	if n := len(lowPosts(e)); n != 1 {
		t.Fatalf("%d warnings after a restart", n)
	}
	// exactly the minimum is recovered; then it falls again: a second warning
	st.setFree("/", 60)
	waitFor(t, "ok at the minimum", func() bool { return e.disk().Volumes[0].Status == domain.VolumeOK })
	settle(t, st)
	if n := len(lowPosts(e)); n != 1 {
		t.Fatalf("%d warnings on recovery", n)
	}
	st.setFree("/", 59.5)
	waitFor(t, "the second warning", func() bool { return len(lowPosts(e)) == 2 })
	if got := lowPosts(e)[1]; got != "nexus disk low: root 59.5 GiB free, minimum 60 GiB" {
		t.Errorf("second title %q", got)
	}
	// the cold volume never went low: no warning names it
	for _, ti := range lowPosts(e) {
		if strings.Contains(ti, "cold") {
			t.Errorf("warning for cold: %s", ti)
		}
	}
	stop()
}

// diskJob is a job of steps: each is the stand-in tool, with an optional disk declaration.
func (e *env) diskJob(id, lane string, disks ...string) string {
	var steps []string
	for _, d := range disks {
		tool := "fake"
		if lane == "background" {
			tool = "fetch"
		}
		extra := ""
		if d != "" {
			extra = `,"disk":` + d
		}
		args := fmt.Sprintf(`["exp1","--marker",%q,"--ignore-server"]`, e.marker)
		if lane != "background" {
			args = fmt.Sprintf(`["exp1","--marker",%q]`, e.marker)
		}
		steps = append(steps, fmt.Sprintf(`{"tool":%q,"args":%s%s}`, tool, args, extra))
	}
	l := ""
	if lane != "" {
		l = `"lane":"` + lane + `",`
	}
	return fmt.Sprintf(`{"id":%q,"owner":"tester",%s"steps":[%s]}`, id, l, strings.Join(steps, ","))
}

// A step that declares a disk need the volume cannot take is not started: it fails with
// disk_low and the numbers, the later steps are skipped, the job fails, the baseline is back.
func TestDiskGuardRefusesAStep(t *testing.T) {
	t.Parallel()
	e, st, _, rec := diskEnv(t)
	st.setFree("/mnt/cold", 180) // minimum 100: 180 - 120 = 60, below it
	e.submit(e.diskJob("big", "", `{"volume":"cold","expect_gib":120}`, ""))
	e.runAll()
	j := e.job("big")
	if j.State != domain.JobFailed || j.Error != domain.CodeDiskLow {
		t.Fatalf("job: %s %q", j.State, j.Error)
	}
	if want := "cold: 180 GiB free, the step expects 120 GiB, which would leave 60 GiB, below the 100 GiB minimum"; j.Run.ErrorDetail != want {
		t.Errorf("detail %q, want %q", j.Run.ErrorDetail, want)
	}
	s1, s2 := j.Run.Steps[0], j.Run.Steps[1]
	if s1.Outcome != domain.OutcomeFailed || s1.Error != domain.CodeDiskLow || s1.PID != 0 || s2.Outcome != domain.OutcomeSkipped {
		t.Errorf("steps: %+v / %+v", s1, s2)
	}
	if len(e.ran()) != 0 {
		t.Errorf("a tool ran: %v", e.ran())
	}
	if rec.got() != 1 {
		t.Errorf("refusals counted: %d", rec.got())
	}
	e.assertBaseline()
	// the job's summary carries the detail
	for _, p := range e.note.all() {
		if p.Title == "job failed big" && (p.Body["error"] != domain.CodeDiskLow || p.Body["error_detail"] == nil) {
			t.Errorf("post: %+v", p.Body)
		}
	}
}

// With room the step runs; a step without disk is not checked, even on a low volume; a
// step on one volume is not held back by another volume being low.
func TestDiskGuardAllowsWhenThereIsRoom(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		free float64 // of the cold volume
		disk string
		ok   bool
	}{
		{"room", 500, `{"volume":"cold","expect_gib":120}`, true},
		{"exactly the minimum is left", 220, `{"volume":"cold","expect_gib":120}`, true},
		{"no disk field, volume nearly full", 1, "", true},
		{"another volume is low", 500, `{"volume":"cold","expect_gib":50}`, true}, // root has 44, below its 60
		{"low volume, small step", 100.5, `{"volume":"cold","expect_gib":0.5}`, true},
		{"just short", 219.9, `{"volume":"cold","expect_gib":120}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, st, _, rec := diskEnv(t)
			st.setFree("/mnt/cold", c.free)
			e.submit(e.diskJob("j", "", c.disk))
			e.runAll()
			j := e.job("j")
			if c.ok && (j.State != domain.JobDone || len(e.ran()) != 1 || rec.got() != 0) {
				t.Errorf("job %s %q %q ran %v refused %d", j.State, j.Error, j.Run.ErrorDetail, e.ran(), rec.got())
			}
			if !c.ok && (j.State != domain.JobFailed || j.Error != domain.CodeDiskLow || len(e.ran()) != 0 || rec.got() != 1) {
				t.Errorf("job %s %q ran %v refused %d", j.State, j.Error, e.ran(), rec.got())
			}
		})
	}
}

// Only the step that declares a need is checked, when it starts: an earlier step runs, a
// later one without disk is skipped once the guarded one is refused.
func TestDiskGuardChecksAtTheStepsStart(t *testing.T) {
	t.Parallel()
	e, st, _, _ := diskEnv(t)
	st.setFree("/mnt/cold", 150)
	e.submit(e.diskJob("mixed", "", "", `{"volume":"cold","expect_gib":100}`, ""))
	e.runAll()
	j := e.job("mixed")
	if j.State != domain.JobFailed || j.Error != domain.CodeDiskLow {
		t.Fatalf("job: %s %q", j.State, j.Error)
	}
	o := []string{string(j.Run.Steps[0].Outcome), string(j.Run.Steps[1].Outcome), string(j.Run.Steps[2].Outcome)}
	if strings.Join(o, " ") != "ok failed skipped" {
		t.Errorf("outcomes %v", o)
	}
	if len(e.ran()) != 1 {
		t.Errorf("ran %v", e.ran())
	}
}

// A volume that cannot be read cannot vouch for the step: it is refused with its own code.
func TestDiskGuardUnreadableVolume(t *testing.T) {
	t.Parallel()
	e, st, _, rec := diskEnv(t)
	st.mu.Lock()
	st.unreadble["/mnt/cold"] = true
	st.mu.Unlock()
	e.submit(e.diskJob("j", "", `{"volume":"cold","expect_gib":1}`))
	e.runAll()
	j := e.job("j")
	if j.State != domain.JobFailed || j.Error != service.CodeDiskUnreadable || !strings.Contains(j.Run.ErrorDetail, "cold: the free space could not be read") || len(e.ran()) != 0 {
		t.Errorf("job %s %q %q", j.State, j.Error, j.Run.ErrorDetail)
	}
	if rec.got() != 0 {
		t.Errorf("an unreadable volume counted as a low refusal: %d", rec.got())
	}
}

// The background lane (model fetch and store) is guarded the same way.
func TestDiskGuardInTheBackgroundLane(t *testing.T) {
	t.Parallel()
	e, st, _, rec := diskEnv(t)
	st.setFree("/mnt/cold", 200)
	e.submit(e.diskJob("fetch-big", "background", `{"volume":"cold","expect_gib":150}`, ""))
	e.submit(e.diskJob("fetch-small", "background", `{"volume":"cold","expect_gib":20}`))
	e.run(func() bool {
		return e.job("fetch-big").State == domain.JobFailed && e.job("fetch-small").State == domain.JobDone
	}, nil)
	j := e.job("fetch-big")
	if j.Error != domain.CodeDiskLow || !strings.HasPrefix(j.Run.ErrorDetail, "cold: 200 GiB free, the step expects 150 GiB, which would leave 50 GiB") || j.Run.Steps[1].Outcome != domain.OutcomeSkipped {
		t.Errorf("job %s %q %q %v", j.State, j.Error, j.Run.ErrorDetail, j.Run.Steps[1].Outcome)
	}
	if rec.got() != 1 {
		t.Errorf("refusals: %d", rec.got())
	}
}

// A job document that names a volume the daemon does not watch is refused at submit.
func TestDiskStepFieldIsCheckedAtSubmit(t *testing.T) {
	t.Parallel()
	e, _, _, _ := diskEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(e.diskJob("bad", "", `{"volume":"scratch","expect_gib":5}`)))
	if err == nil || !strings.Contains(err.Error(), `volume "scratch" is not configured`) {
		t.Errorf("err = %v", err)
	}
}
