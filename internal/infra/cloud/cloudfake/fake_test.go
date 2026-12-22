// SPDX-License-Identifier: Apache-2.0
package cloudfake

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func spec(id string) domain.WorkloadSpec {
	return domain.WorkloadSpec{
		ID:      id,
		Runtime: domain.CloudRuntimeKind("burst"),
		Image:   "registry.example/app:1",
		Timeout: time.Hour,
		Labels:  map[string]string{"nexus.cluster": "c1"},
	}
}

func TestRuntimeLifecycle(t *testing.T) {
	t.Parallel()
	clk := newFakeClock()
	rt := NewRuntime("burst", WithClock(clk.Now))
	ctx := context.Background()

	h, err := rt.Run(ctx, spec("job-1"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	st, err := rt.Status(ctx, "job-1")
	if err != nil || st.State != domain.WorkloadCreated || st.Runtime != "cloud:burst" {
		t.Fatalf("queued Status = %+v, %v", st, err)
	}
	// Run again with the same name adopts the task instead of submitting.
	if _, err := rt.Run(ctx, spec("job-1")); err != nil {
		t.Fatal(err)
	}
	if n := len(rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d, want 1", n)
	}
	if err := rt.Start("job-1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := rt.Status(ctx, "job-1"); st.State != domain.WorkloadRunning {
		t.Fatalf("running Status = %+v", st)
	}
	if err := rt.Finish("job-1", domain.ExitRecord{ExitCode: 137, OOMKilled: true}); err != nil {
		t.Fatal(err)
	}
	rec, err := h.Wait(ctx)
	if err != nil || rec.ExitCode != 137 || !rec.OOMKilled || !rec.FinishedAt.Equal(clk.Now()) {
		t.Fatalf("Wait = %+v, %v", rec, err)
	}
	st, _ = rt.Status(ctx, "job-1")
	if st.State != domain.WorkloadExited || st.Exit == nil || !st.Exit.OOMKilled {
		t.Fatalf("exited Status = %+v", st)
	}
	d, err := rt.StatusDetail(ctx, "job-1")
	if err != nil || d.State != StateFailed || d.ProviderID == "" {
		t.Fatalf("StatusDetail = %+v, %v", d, err)
	}
	if err := rt.Teardown(ctx, "job-1"); err != nil {
		t.Fatalf("Teardown of finished task: %v", err)
	}
}

func TestRuntimeRefusals(t *testing.T) {
	t.Parallel()
	rt := NewRuntime("burst", WithDeviceClasses(domain.DeviceClassGPU))
	ctx := context.Background()
	other := spec("x")
	other.Runtime = domain.CloudRuntimeKind("other")
	if _, err := rt.Run(ctx, other); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("other pool = %v", err)
	}
	noTimeout := spec("x")
	noTimeout.Timeout = 0
	if _, err := rt.Run(ctx, noTimeout); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("no timeout = %v", err)
	}
	gpu := spec("gpu")
	gpu.DeviceClasses = []domain.DeviceClass{domain.DeviceClassGPU}
	if _, err := rt.Run(ctx, gpu); err != nil {
		t.Errorf("declared gpu refused: %v", err)
	}
	cpuOnly := NewRuntime("burst")
	if _, err := cpuOnly.Run(ctx, gpu); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("undeclared gpu = %v", err)
	}
	if n := len(cpuOnly.Submissions()); n != 0 {
		t.Errorf("refused spec submitted %d tasks", n)
	}
}

func TestRuntimeStopQueuedAndTeardown(t *testing.T) {
	t.Parallel()
	rt := NewRuntime("burst")
	ctx := context.Background()
	h, err := rt.Run(ctx, spec("job-1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Teardown(ctx, "job-1"); err == nil {
		t.Fatal("Teardown of a queued task succeeded")
	}
	if err := h.Stop(ctx, time.Second); err != nil {
		t.Fatalf("Stop queued: %v", err)
	}
	rec, err := h.Wait(ctx)
	if err != nil || rec.ExitCode != StopExitCode {
		t.Fatalf("Wait after Stop = %+v, %v", rec, err)
	}
	if !rt.Tasks()[0].Stopped {
		t.Fatal("task not marked stopped")
	}
	if err := rt.Teardown(ctx, "job-1"); err != nil {
		t.Fatalf("Teardown after Stop: %v", err)
	}
	if err := rt.Teardown(ctx, "never-existed"); err != nil {
		t.Fatalf("Teardown of a missing task: %v", err)
	}
	if err := rt.Stop(ctx, "never-existed", 0); !errors.Is(err, domain.ErrWorkloadNotFound) {
		t.Fatalf("Stop of a missing task = %v", err)
	}
}

func TestRuntimeWaitHonoursContext(t *testing.T) {
	t.Parallel()
	rt := NewRuntime("burst")
	h, err := rt.Run(context.Background(), spec("job-1"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait with cancelled context = %v", err)
	}
}

func TestRuntimeLaggingLookupAndDuplicates(t *testing.T) {
	t.Parallel()
	clk := newFakeClock()
	rt := NewRuntime("burst", WithClock(clk.Now))
	ctx := context.Background()
	if _, err := rt.Run(ctx, spec("job-1")); err != nil {
		t.Fatal(err)
	}
	rt.HideUntil("job-1", clk.Now().Add(time.Minute))
	if _, err := rt.Status(ctx, "job-1"); !errors.Is(err, domain.ErrWorkloadNotFound) {
		t.Fatalf("hidden Status = %v", err)
	}
	if l, _ := rt.List(ctx, nil); len(l) != 0 {
		t.Fatalf("hidden List = %+v", l)
	}
	clk.Advance(time.Minute)
	if _, err := rt.Status(ctx, "job-1"); err != nil {
		t.Fatalf("Status after lag: %v", err)
	}

	// A duplicate with the same name: lookups see the oldest.
	dupID := rt.InjectTask(spec("job-1"))
	first := rt.Tasks()[0].ProviderID
	if d, _ := rt.StatusDetail(ctx, "job-1"); d.ProviderID != first {
		t.Fatalf("StatusDetail adopted %q, want oldest %q", d.ProviderID, first)
	}
	if l, _ := rt.List(ctx, map[string]string{"nexus.cluster": "c1"}); len(l) != 2 {
		t.Fatalf("List with duplicate = %d tasks, want 2", len(l))
	}
	if l, _ := rt.List(ctx, map[string]string{"nexus.cluster": "c2"}); len(l) != 0 {
		t.Fatalf("List other cluster = %+v", l)
	}
	if err := rt.TerminateProviderID(dupID); err != nil {
		t.Fatal(err)
	}
	if l, _ := rt.List(ctx, nil); len(l) != 1 {
		t.Fatalf("List after terminating duplicate = %d, want 1", len(l))
	}

	rt.Vanish("job-1")
	if _, err := rt.Status(ctx, "job-1"); !errors.Is(err, domain.ErrWorkloadNotFound) {
		t.Fatalf("Status after Vanish = %v", err)
	}
}

func TestRuntimeLogs(t *testing.T) {
	t.Parallel()
	rt := NewRuntime("burst")
	ctx := context.Background()
	if _, err := rt.Run(ctx, spec("job-1")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if cur, err := rt.StreamLogs(ctx, "job-1", "", &buf); err != nil || cur != "" || buf.Len() != 0 {
		t.Fatalf("empty read = %q, %q, %v (must keep the cursor)", buf.String(), cur, err)
	}
	if err := rt.AppendLog("job-1", "a", "b"); err != nil {
		t.Fatal(err)
	}
	cur, err := rt.StreamLogs(ctx, "job-1", "", &buf)
	if err != nil || buf.String() != "a\nb\n" {
		t.Fatalf("StreamLogs = %q, %q, %v", buf.String(), cur, err)
	}
	_ = rt.AppendLog("job-1", "c")
	boom := errors.New("throttled")
	rt.FailNext(OpStreamLogs, boom)
	if next, err := rt.StreamLogs(ctx, "job-1", cur, &buf); !errors.Is(err, boom) || next != cur {
		t.Fatalf("failing StreamLogs = %q, %v", next, err)
	}
	buf.Reset()
	cur, err = rt.StreamLogs(ctx, "job-1", cur, &buf)
	if err != nil || buf.String() != "c\n" || cur != "3" {
		t.Fatalf("resumed StreamLogs = %q, %q, %v", buf.String(), cur, err)
	}
	if _, err := rt.StreamLogs(ctx, "job-1", "bogus", &buf); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("bad cursor = %v", err)
	}
	out, err := rt.Logs(ctx, "job-1", 2, 0)
	if err != nil || string(out) != "b\nc\n" {
		t.Fatalf("Logs tail = %q, %v", out, err)
	}
	out, _ = rt.Logs(ctx, "job-1", 0, 3)
	if string(out) != "\nc\n" {
		t.Fatalf("Logs maxBytes = %q", out)
	}
}

func TestRuntimeFailNext(t *testing.T) {
	t.Parallel()
	rt := NewRuntime("burst")
	ctx := context.Background()
	boom := errors.New("denied")
	rt.FailNext(OpRun, boom)
	if _, err := rt.Run(ctx, spec("job-1")); !errors.Is(err, boom) {
		t.Fatalf("Run = %v", err)
	}
	if n := len(rt.Submissions()); n != 0 {
		t.Fatalf("failed Run submitted %d tasks", n)
	}
	if _, err := rt.Run(ctx, spec("job-1")); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	for _, op := range []string{OpStatus, OpList, OpStop, OpTeardown, OpLogs, OpStatusDetail} {
		rt.FailNext(op, boom)
	}
	if _, err := rt.Status(ctx, "job-1"); !errors.Is(err, boom) {
		t.Errorf("Status = %v", err)
	}
	if _, err := rt.List(ctx, nil); !errors.Is(err, boom) {
		t.Errorf("List = %v", err)
	}
	if err := rt.Stop(ctx, "job-1", 0); !errors.Is(err, boom) {
		t.Errorf("Stop = %v", err)
	}
	if err := rt.Teardown(ctx, "job-1"); !errors.Is(err, boom) {
		t.Errorf("Teardown = %v", err)
	}
	if _, err := rt.Logs(ctx, "job-1", 0, 0); !errors.Is(err, boom) {
		t.Errorf("Logs = %v", err)
	}
	if _, err := rt.StatusDetail(ctx, "job-1"); !errors.Is(err, boom) {
		t.Errorf("StatusDetail = %v", err)
	}
}

func TestRuntimeThroughRouter(t *testing.T) {
	t.Parallel()
	rt := NewRuntime("burst", WithDeviceClasses(domain.DeviceClassGPU))
	router := domain.NewRuntimeRouter(nil, rt)
	s := spec("job-1")
	s.DeviceClasses = []domain.DeviceClass{domain.DeviceClassGPU}
	if _, err := router.Run(context.Background(), s); err != nil {
		t.Fatalf("router.Run: %v", err)
	}
	st, err := router.Status(context.Background(), rt.Kind(), "job-1")
	if err != nil || st.State != domain.WorkloadCreated {
		t.Fatalf("router.Status = %+v, %v", st, err)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	t.Parallel()
	s := NewStore()
	ctx := context.Background()
	if s.Kind() != StoreKind {
		t.Fatalf("Kind = %q", s.Kind())
	}
	if err := s.Upload(ctx, "p/c/j/src.tar.zst", strings.NewReader("source"), 6); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if err := s.Upload(ctx, "p/c/j/x", strings.NewReader("abc"), 4); err == nil {
		t.Fatal("Upload with wrong size succeeded")
	}
	if err := s.Upload(ctx, "/abs", strings.NewReader(""), 0); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("absolute key = %v", err)
	}
	size, found, err := s.Stat(ctx, "p/c/j/src.tar.zst")
	if err != nil || !found || size != 6 {
		t.Fatalf("Stat = %d %v %v", size, found, err)
	}
	if _, found, _ := s.Stat(ctx, "p/c/j/missing"); found {
		t.Fatal("Stat found a missing key")
	}
	var buf bytes.Buffer
	if n, err := s.Download(ctx, "p/c/j/src.tar.zst", &buf, 6); err != nil || n != 6 || buf.String() != "source" {
		t.Fatalf("Download = %d %q %v", n, buf.String(), err)
	}
	buf.Reset()
	if _, err := s.Download(ctx, "p/c/j/src.tar.zst", &buf, 5); !errors.Is(err, domain.ErrStagingTooLarge) || buf.Len() != 0 {
		t.Fatalf("oversize Download = %v, wrote %d", err, buf.Len())
	}
	if _, err := s.Download(ctx, "p/c/j/src.tar.zst", &buf, 0); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("Download without limit = %v", err)
	}
	if _, err := s.Download(ctx, "p/c/j/missing", &buf, 10); !errors.Is(err, domain.ErrStagingNotFound) {
		t.Fatalf("missing Download = %v", err)
	}
	s.Put("p/c/k/out.json", []byte("{}"))
	if err := s.DeletePrefix(ctx, "p/c/j/"); err != nil {
		t.Fatal(err)
	}
	if keys := s.Keys(); len(keys) != 1 || keys[0] != "p/c/k/out.json" {
		t.Fatalf("Keys after DeletePrefix = %v", keys)
	}
	if err := s.DeletePrefix(ctx, ""); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("empty DeletePrefix = %v", err)
	}
}

func TestStoreSignedTransfers(t *testing.T) {
	t.Parallel()
	clk := newFakeClock()
	s := NewStore(WithStoreClock(clk.Now))
	ctx := context.Background()
	s.Put("j/manifest.json", []byte(`{"v":1}`))
	getURL, err := s.SignGet(ctx, "j/manifest.json", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := s.GetSigned(getURL); err != nil || string(data) != `{"v":1}` {
		t.Fatalf("GetSigned = %q, %v", data, err)
	}
	up, err := s.SignUpload(ctx, "j/out.tar.zst", time.Hour, 4)
	if err != nil {
		t.Fatal(err)
	}
	if up.Method != domain.SignedUploadPOST || !up.SizeEnforced || up.Fields["key"] != "j/out.tar.zst" {
		t.Fatalf("SignUpload = %+v", up)
	}
	if err := s.PostSigned(up, []byte("12345")); !errors.Is(err, domain.ErrStagingTooLarge) {
		t.Fatalf("oversize PostSigned = %v", err)
	}
	if err := s.PostSigned(up, nil); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("empty PostSigned = %v", err)
	}
	if err := s.PostSigned(up, []byte("1234")); err != nil {
		t.Fatalf("PostSigned: %v", err)
	}
	if data, ok := s.Get("j/out.tar.zst"); !ok || string(data) != "1234" {
		t.Fatalf("Get = %q %v", data, ok)
	}
	// A GET URL cannot upload, and an upload URL cannot read.
	if err := s.PostSigned(domain.SignedUpload{URL: getURL}, []byte("x")); err == nil {
		t.Fatal("upload through a GET URL succeeded")
	}
	if _, err := s.GetSigned(up.URL); err == nil {
		t.Fatal("read through an upload URL succeeded")
	}
	clk.Advance(time.Hour)
	if _, err := s.GetSigned(getURL); err == nil {
		t.Fatal("expired GET URL worked")
	}
	if err := s.PostSigned(up, []byte("1")); err == nil {
		t.Fatal("expired upload URL worked")
	}
	if _, err := s.SignUpload(ctx, "j/x", time.Hour, 0); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("SignUpload without limit = %v", err)
	}
	if _, err := s.SignGet(ctx, "j/x", 0); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("SignGet with zero ttl = %v", err)
	}
}

func TestStoreUnenforcedSizeAndCredentialLifetime(t *testing.T) {
	t.Parallel()
	clk := newFakeClock()
	s := NewStore(WithStoreClock(clk.Now), WithoutSizeEnforcement(), WithCredentialsExpiry(clk.Now().Add(2*time.Hour)))
	ctx := context.Background()
	up, err := s.SignUpload(ctx, "j/out.tar.zst", time.Hour, 4)
	if err != nil {
		t.Fatal(err)
	}
	if up.Method != domain.SignedUploadPUT || up.SizeEnforced || len(up.Fields) != 0 {
		t.Fatalf("unenforced SignUpload = %+v", up)
	}
	if err := s.PostSigned(up, []byte("more than four")); err != nil {
		t.Fatalf("unenforced PostSigned refused: %v", err)
	}
	if _, err := s.SignGet(ctx, "j/x", 3*time.Hour); !errors.Is(err, domain.ErrStagingCredentialsTTL) {
		t.Fatalf("SignGet past credential expiry = %v", err)
	}
	if _, err := s.SignUpload(ctx, "j/x", 3*time.Hour, 4); !errors.Is(err, domain.ErrStagingCredentialsTTL) {
		t.Fatalf("SignUpload past credential expiry = %v", err)
	}
	clk.Advance(90 * time.Minute)
	if _, err := s.SignGet(ctx, "j/x", time.Hour); !errors.Is(err, domain.ErrStagingCredentialsTTL) {
		t.Fatalf("SignGet near credential expiry = %v", err)
	}
	if _, err := s.SignGet(ctx, "j/x", 30*time.Minute); err != nil {
		t.Fatalf("SignGet within credential lifetime: %v", err)
	}
}

func TestStoreFailNext(t *testing.T) {
	t.Parallel()
	s := NewStore()
	ctx := context.Background()
	boom := errors.New("staging down")
	for _, op := range []string{OpUpload, OpDownload, OpStat, OpDeletePrefix, OpSignGet, OpSignUpload} {
		s.FailNext(op, boom)
	}
	if err := s.Upload(ctx, "k", strings.NewReader("x"), 1); !errors.Is(err, boom) {
		t.Errorf("Upload = %v", err)
	}
	if _, ok := s.Get("k"); ok {
		t.Error("failed Upload stored the object")
	}
	var buf bytes.Buffer
	if _, err := s.Download(ctx, "k", &buf, 1); !errors.Is(err, boom) {
		t.Errorf("Download = %v", err)
	}
	if _, _, err := s.Stat(ctx, "k"); !errors.Is(err, boom) {
		t.Errorf("Stat = %v", err)
	}
	if err := s.DeletePrefix(ctx, "k"); !errors.Is(err, boom) {
		t.Errorf("DeletePrefix = %v", err)
	}
	if _, err := s.SignGet(ctx, "k", time.Minute); !errors.Is(err, boom) {
		t.Errorf("SignGet = %v", err)
	}
	if _, err := s.SignUpload(ctx, "k", time.Minute, 1); !errors.Is(err, boom) {
		t.Errorf("SignUpload = %v", err)
	}
}
