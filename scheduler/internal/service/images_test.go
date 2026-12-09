package service_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	localRef   = "localhost/gufo-runtime:main-0123456789ab"
	localBlock = `{"image_tag":"main-0123456789ab","flags":{"--sessions":"6"}}`
	releaseRef = "ghcr.io/gufo-org/toolboxes/gufo-runtime:0.35.0"
	baseRef    = "ghcr.io/gufo-org/toolboxes/gufo-runtime:0.34.0"
)

var (
	idA = strings.Repeat("a1", 32)
	idB = strings.Repeat("b2", 32)
	idC = strings.Repeat("c3", 32)
)

func (e *env) images(lines ...string) { e.write("images", strings.Join(lines, "\n")+"\n") }

// A locally built image that is not in the store: the job fails before anything is
// touched, and nothing is restarted for it.
func TestLocalImageAbsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	job := e.submit(e.doc("gone", localBlock, 5, "fake"))
	if w := e.svc.Warnings(ctx, &job.Spec); len(w) != 1 || !strings.Contains(w[0], localRef+" is not on the test machine now") || !strings.Contains(w[0], "image_absent") {
		t.Errorf("the submit does not say that the image is absent: %v", w)
	}
	if d, err := e.svc.DryRun(ctx, []byte(e.doc("gone2", localBlock, 5, "fake"))); err != nil || len(d.Warnings) != 1 || !d.ImageAbsent {
		t.Errorf("dry run: %+v %v", d, err)
	}
	if d, err := e.svc.DryRun(ctx, []byte(e.doc("rel2", `{"image_tag":"0.35.0"}`, 5, "fake"))); err != nil || d.ImageAbsent {
		t.Errorf("dry run of a release image: %+v %v", d, err)
	}
	if order, err := e.svc.Order(ctx); err != nil || len(order) != 1 || !order[0].ImageAbsent {
		t.Errorf("the order view does not say that the image is not built yet: %+v %v", order, err)
	}
	e.add("after", `"baseline"`, 1)
	e.runAll()
	gone := e.job("gone")
	eq(t, "state", gone.State, domain.JobFailed)
	eq(t, "error", gone.Error, domain.CodeImageAbsent)
	for _, sha := range e.restarts() {
		eq(t, "a restart's unit", sha, e.baseSHA) // only the baseline job's own start of the server
	}
	eq(t, "the job behind it", e.job("after").State, domain.JobDone)
	eq(t, "halted", e.halted(), "")
	if strings.Contains(e.read("gufo.container"), "localhost/") {
		t.Error("the unit was written for an image that is not there")
	}
	e.assertBaseline()

	// present: no warning, and it runs
	e.images(localRef + " " + idA)
	job = e.submit(e.doc("here", localBlock, 0, "fake"))
	if w := e.svc.Warnings(ctx, &job.Spec); len(w) != 0 {
		t.Errorf("a warning for an image that is there: %v", w)
	}
	during := ""
	e.run(e.queueEmpty, func() {
		during = e.read("gufo.container")
		if q, _ := e.svc.Queue(ctx); q.InstalledImageID != idA[:12] {
			t.Errorf("the queue state's image id: %q", q.InstalledImageID)
		}
	})
	if !strings.Contains(during, "\nImage="+localRef+"\nPull=never\n") {
		t.Error("the installed unit does not name the local image with Pull=never")
	}
	here := e.job("here")
	eq(t, "state", here.State, domain.JobDone)
	eq(t, "image id", here.Run.ImageID, idA)
	eq(t, "rebuilt", here.Run.ImageRebuilt, false)
	if here.Run.Props == nil || here.Run.Props.TotalSlots != 6 {
		t.Errorf("props: %+v", here.Run.Props)
	}
	e.assertBaseline()

	// a release image that is not there keeps its own code
	e.add("rel", `{"image_tag":"0.36.0"}`, 0)
	e.runAll()
	eq(t, "a missing release image", e.job("rel").Error, domain.CodeImageMissing)
}

// The image id is recorded for every job, and a tag that was built again is another
// configuration: the server is restarted although the unit is the same.
func TestImageIDAndRebuiltTag(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.images(baseRef+" "+idC, releaseRef, localRef+" "+idA)
	e.add("t1", localBlock, 5, "--spans", "6", "--sleep", "0.2")
	e.add("t2", localBlock, 4) // the same block; the tag is rebuilt while t1 runs
	e.add("t3", localBlock, 3) // the same block and the same image as t2
	e.add("base", `"baseline"`, 1)
	e.add("rel", `{"image_tag":"0.35.0"}`, 0)
	e.run(e.queueEmpty, func() { e.images(baseRef+" "+idC, releaseRef, localRef+" "+idB) })
	t1, t2, t3 := e.job("t1"), e.job("t2"), e.job("t3")
	for _, j := range []*domain.Job{t1, t2, t3, e.job("base"), e.job("rel")} {
		eq(t, j.ID, j.State, domain.JobDone)
	}
	eq(t, "t1 image", t1.Run.ImageID, idA)
	eq(t, "t2 image", t2.Run.ImageID, idB)
	eq(t, "t3 image", t3.Run.ImageID, idB)
	eq(t, "t1 rebuilt", t1.Run.ImageRebuilt, false)
	eq(t, "t2 restarted for the rebuilt tag", t2.Run.Restarted && t2.Run.ImageRebuilt, true)
	eq(t, "t3 restarted", t3.Run.Restarted || t3.Run.ImageRebuilt, false)
	eq(t, "the baseline job's image", e.job("base").Run.ImageID, idC)
	eq(t, "the release job's image", e.job("rel").Run.ImageID, domain.SHA256Text(releaseRef))
	v := e.variantSHA(localBlock)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{v, v, e.baseSHA, e.variantSHA(`{"image_tag":"0.35.0"}`), e.baseSHA}, " "))
	if !strings.Contains(e.logs.String(), "the image tag was rebuilt since the server was started") {
		t.Error("the log does not say why the server was restarted")
	}
	e.assertBaseline()
}

func (e *env) buildDoc(id string, prio int, extra ...string) string {
	return e.doc(id, `"stopped"`, prio, "build", append([]string{"--no-server"}, extra...)...)
}

// A job that runs with the model server stopped: a build that needs the machine. The tool
// leaves an image in the store, and the job behind it uses that image.
func TestServerStoppedForABuild(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.svc.Submit(ctx, []byte(e.doc("no", `"stopped"`, 0, "fake"))); err == nil || !strings.Contains(err.Error(), "needs the model server") {
		t.Fatalf("a job of a tool that needs the server was accepted with the server stopped: %v", err)
	}
	e.submit(e.buildDoc("build1", 5, "--spans", "5", "--sleep", "0.2", "--image-store", filepath.Join(e.fake, "images"), "--image", localRef+" "+idA))
	uses := e.submit(e.doc("uses", localBlock, 1, "fake"))
	if w := e.svc.Warnings(ctx, &uses.Spec); len(w) != 1 {
		t.Errorf("queued behind its build, the job is accepted with a warning: %v", w)
	}
	state, serverStopped, installed, lock, other := "", false, "", "", ""
	e.run(e.queueEmpty, func() {
		state, _ = e.mach.ServiceState(ctx)
		q, _ := e.svc.Queue(ctx)
		serverStopped, installed = q.ServerStopped, q.Installed
		lock, other = e.companion("side-lock.service"), e.companion("side-other.service")
	})
	eq(t, "the service during the build", state, "inactive")
	eq(t, "the queue state says stopped", serverStopped, true)
	eq(t, "the unit during the build", installed, "baseline")
	eq(t, "the units that belong to the server", lock+" "+other, "inactive inactive")
	b := e.job("build1")
	eq(t, "state", b.State, domain.JobDone) // the tool exits 9 when the server answers
	eq(t, "recorded", b.Run.ServerStopped, true)
	eq(t, "restarted for it", b.Run.Restarted, false)
	eq(t, "props", b.Run.Props == nil, true)
	eq(t, "stopped companions recorded", strings.Join(b.Run.StoppedCompanions, ","), "side-lock.service,side-other.service")
	eq(t, "spans", len(b.Run.Steps) == 1 && b.Run.Steps[0].Spans == 5, true)
	u := e.job("uses")
	eq(t, "the job that uses the built image", u.State, domain.JobDone)
	eq(t, "its image", u.Run.ImageID, idA)
	eq(t, "stops", strings.TrimSpace(e.read("stops")), "stop")
	// started again with the variant of the next job, then the baseline, verified
	eq(t, "restarts", strings.Join(e.restarts(), " "), e.variantSHA(localBlock)+" "+e.baseSHA)
	eq(t, "companions at the end", e.companion("side-lock.service")+" "+e.companion("side-other.service"), "active active")
	if q, _ := e.svc.Queue(ctx); q.ServerStopped {
		t.Error("the queue state still says stopped")
	}
	e.assertBaseline()

	// the last job of the queue: the baseline is started again and verified
	e.submit(e.buildDoc("build2", 0))
	e.runAll()
	eq(t, "build2", e.job("build2").State, domain.JobDone)
	eq(t, "started again", e.restarts()[len(e.restarts())-1], e.baseSHA)
	e.assertBaseline()

	// with a default state, that state returns
	e.setState("alt", `{"server":{"flags":{"--sessions":"8"}}}`)
	if _, err := e.svc.SetDefaultState(ctx, "alt", "tester"); err != nil {
		t.Fatal(err)
	}
	e.run(e.installed("alt"), nil)
	e.submit(e.buildDoc("build3", 0, "--spans", "3", "--sleep", "0.2"))
	state = ""
	e.run(func() bool { return e.job("build3").State == domain.JobDone && e.installed("alt")() }, func() { state, _ = e.mach.ServiceState(ctx) })
	eq(t, "the service during the build", state, "inactive")
	eq(t, "slots under the state that returned", e.slots(), 8)
}

func TestServerThatDoesNotStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.write("fail_stop", "1")
	e.add("first", `"baseline"`, 9) // the server is up when the build's turn comes
	e.submit(e.buildDoc("stuck", 5))
	e.add("after", `"baseline"`, 0)
	e.runAll()
	eq(t, "state", e.job("stuck").State, domain.JobFailed)
	eq(t, "error", e.job("stuck").Error, domain.CodeServerNotStopped)
	eq(t, "the job behind it", e.job("after").State, domain.JobDone)
	eq(t, "halted", e.halted(), "")
	e.assertBaseline()
}

// A stopped job that is interrupted: a new daemon starts the server again and verifies it.
func TestServerStoppedAndTheRunnerStops(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.submit(e.buildDoc("cut", 0, "--spans", "40", "--sleep", "0.3"))
	e.run(e.stepRunning, nil)
	e.assertBaseline() // the runner's stop restores
	e.build()
	e.runAll()
	eq(t, "state", e.job("cut").State, domain.JobDone)
	e.assertBaseline()
}
