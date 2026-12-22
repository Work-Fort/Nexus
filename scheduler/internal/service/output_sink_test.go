// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	_ "github.com/Work-Fort/Nexus/scheduler/internal/infra/outputsink" // registers the web-bundle sink type
)

// testSinkType is a sink type of the tests only: Nexus is generic over sink types.
const testSinkType = "test-sink"

func init() {
	domain.RegisterOutputSinkType(testSinkType, domain.OutputSinkType{CheckTarget: func(target string) error {
		if target == "refused" {
			return errors.New("not a test target")
		}
		return nil
	}})
}

// fakeSink is an output uploader that keeps what it was given and answers with a receipt (or
// err).
type fakeSink struct {
	mu      sync.Mutex
	uploads []domain.OutputUpload
	err     error
}

func (f *fakeSink) UploadOutputs(_ context.Context, u domain.OutputUpload) (domain.OutputSinkReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, u)
	if f.err != nil {
		return domain.OutputSinkReceipt{}, f.err
	}
	return domain.OutputSinkReceipt{Type: u.Sink.Type, Ref: u.Sink.Target + "/" + u.JobID + "@" + u.SourceSHA, Digest: strings.Repeat("ab", 32)}, nil
}

func sinkDoc(be *buildEnv, id string, outputs string) string {
	return fmt.Sprintf(`{"id":%q,"owner":"agent","build":{"profile":"app","repo":"demo","ref":%q,"params":{"package":"server"}},`+
		`"output_sink":{"type":"test-sink","target":"t1","output_names":[%s]}}`, id, be.commits[1], outputs)
}

// A build with an output sink uploads its declared outputs (with the job's identity and the
// commit it built) before it ends done; the receipt is kept on the job, in GET and in
// job.finished.
func TestBuildUploadsOutputsBeforeDone(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	sink := &fakeSink{}
	be.sink = sink
	log := &eventLog{}
	be.events = log
	be.build()
	be.submit(sinkDoc(be, "b1", `"target/release"`))
	be.run(be.is("b1", domain.JobDone), nil)
	if len(sink.uploads) != 1 {
		t.Fatalf("uploads: %d", len(sink.uploads))
	}
	u := sink.uploads[0]
	eq(t, "job", u.JobID, "b1")
	eq(t, "owner", u.Owner, "agent")
	eq(t, "commit", u.SourceSHA, be.commits[1])
	if len(u.Files) != 1 || u.Files[0].Path != "server" || u.Files[0].Artifact.Name != "target/release/server" {
		t.Fatalf("files: %+v", u.Files)
	}
	if _, err := os.Stat(filepath.Join(u.Root, "target", "release", "server")); err != nil {
		t.Errorf("the output is not on disk under the root: %v", err)
	}
	eq(t, "target", u.Sink.Target, "t1")
	want := domain.OutputSinkReceipt{Type: testSinkType, Ref: "t1/b1@" + be.commits[1], Digest: strings.Repeat("ab", 32)}
	j := be.job("b1")
	if j.Run.SinkReceipt == nil || *j.Run.SinkReceipt != want {
		t.Errorf("receipt on the run: %+v", j.Run.SinkReceipt)
	}
	d, err := be.svc.Get(context.Background(), "b1")
	if err != nil || d.SinkReceipt == nil || *d.SinkReceipt != want {
		t.Errorf("receipt in GET: %v %+v", err, d.SinkReceipt)
	}
	evs, _ := log.of("b1")
	fin, _ := evs[len(evs)-1].Payload.(*nexusv1.JobFinished)
	r := fin.GetSinkReceipt()
	if fin.GetState() != "done" || r.GetType() != want.Type || r.GetRef() != want.Ref || r.GetDigest() != want.Digest {
		t.Errorf("job.finished: %v", fin)
	}
}

// A sink that refuses the outputs fails the job with output_upload_failed and the sink's
// detail; no receipt is kept. So does a sink that is not configured, and outputs that match
// no artifact (nothing is uploaded then).
func TestBuildOutputUploadFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, outputs, detail string
		sink                  *fakeSink
		uploads               int
	}{
		{"refused", `"target/release"`, "too_large: over the limit", &fakeSink{err: errors.New("too_large: over the limit")}, 1},
		{"no sink", `"target/release"`, "no output sink is configured", nil, 0},
		{"no match", `"web"`, "output web matched no artifact", &fakeSink{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			be := newBuildEnv(t, 8)
			if tc.sink != nil {
				be.sink = tc.sink
			}
			log := &eventLog{}
			be.events = log
			be.build()
			be.submit(sinkDoc(be, "b1", tc.outputs))
			be.run(be.is("b1", domain.JobFailed), nil)
			j := be.job("b1")
			eq(t, "error", j.Error, domain.CodeOutputUploadFailed)
			if !strings.Contains(j.Run.ErrorDetail, tc.detail) || j.Run.SinkReceipt != nil {
				t.Errorf("detail %q receipt %+v", j.Run.ErrorDetail, j.Run.SinkReceipt)
			}
			if tc.sink != nil && len(tc.sink.uploads) != tc.uploads {
				t.Errorf("uploads: %d", len(tc.sink.uploads))
			}
			evs, _ := log.of("b1")
			fin, _ := evs[len(evs)-1].Payload.(*nexusv1.JobFinished)
			if fin.GetError() != domain.CodeOutputUploadFailed || fin.SinkReceipt != nil {
				t.Errorf("job.finished: %v", fin)
			}
		})
	}
}

// output_sink is refused outside build jobs and when malformed: an unknown type, a missing
// or empty target, a target its type refuses (a web-bundle target is "<project_id>/<app_id>"
// with Combine's ID rule), the deprecated fields, bad output names.
func TestOutputSinkIsChecked(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	withSink := func(id, sink string) string {
		doc := sinkDoc(be, id, `"web"`)
		return doc[:strings.Index(doc, `"output_sink":`)] + `"output_sink":` + sink + "}"
	}
	for _, doc := range []string{
		`{"owner":"agent","lane":"background","steps":[{"tool":"fetch","args":["exp1"]}],"output_sink":{"type":"test-sink","target":"t","output_names":["web"]}}`,
		withSink("b2", `{"type":"s3","target":"t","output_names":["web"]}`),
		withSink("b3", `{"type":"test-sink","output_names":["web"]}`),
		withSink("b4", `{"type":"test-sink","target":"","output_names":["web"]}`),
		withSink("b5", `{"type":"test-sink","target":"refused","output_names":["web"]}`),
		withSink("b6", `{"type":"test-sink","target":"t","project_id":"p","output_names":["web"]}`),
		withSink("b7", `{"type":"web-bundle","target":"p/a/b","output_names":["web"]}`),
		withSink("b8", `{"type":"web-bundle","target":"p/","output_names":["web"]}`),
		withSink("b9", `{"type":"web-bundle","target":"p/a b","output_names":["web"]}`),
		sinkDoc(be, "b10", `"../web"`),
		sinkDoc(be, "b11", ``),
	} {
		if _, err := be.svc.Submit(context.Background(), []byte(doc)); err == nil {
			t.Errorf("accepted: %s", doc)
		}
	}
	webBundle := func(id, owner string) string {
		return strings.Replace(withSink(id, `{"type":"web-bundle","target":"Proj/app.1","output_names":["web"]}`), `"owner":"agent"`, `"owner":`+owner, 1)
	}
	if _, err := be.svc.Submit(context.Background(), []byte(webBundle("b12", `"agent:flow"`))); err != nil {
		t.Errorf("web-bundle target refused: %v", err)
	}
	if _, err := be.svc.Submit(context.Background(), []byte(webBundle("b13", `"user:3f9a-subject"`))); err != nil {
		t.Errorf("user owner refused: %v", err)
	}
	// A web-bundle sink needs a typed owner: an unprefixed or other-kind owner is a 400 that
	// names the rule. Other sink types take a plain owner.
	for i, owner := range []string{`"agent"`, `"team:x"`, `"agent:"`, `"user"`, `":x"`} {
		_, err := be.svc.Submit(context.Background(), []byte(webBundle(fmt.Sprintf("o%d", i), owner)))
		var ve *domain.ValidationError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), "agent:<principal id>") {
			t.Errorf("owner %s: %v, want a validation error naming the rule", owner, err)
		}
	}
}

// A caller whose build:submit has a job_scope gets its owner from its authenticated identity
// on a web-bundle job: a person signed in by OIDC is "user:<subject>", any other principal
// "agent:<subject>". Naming another owner is refused (403).
func TestOutputSinkOwnerOfAScopedCaller(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	worker, _ := be.scoped(t)
	person := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "worker", AuthMethod: "oidc"})
	doc := func(id, owner string) string {
		d := sinkDoc(be, id, `"web"`)
		d = strings.Replace(d, `"type":"test-sink","target":"t1"`, `"type":"web-bundle","target":"p/a"`, 1)
		if owner == "" {
			return strings.Replace(d, `"owner":"agent",`, "", 1)
		}
		return strings.Replace(d, `"owner":"agent"`, `"owner":`+owner, 1)
	}
	for _, c := range []struct {
		ctx       context.Context
		id, owner string
		want      string
	}{
		{worker, "s1", "", "agent:worker"},
		{worker, "s2", `"agent:worker"`, "agent:worker"},
		{worker, "s3", `"worker"`, "agent:worker"},
		{person, "s4", "", "user:worker"},
		{person, "s5", `"user:worker"`, "user:worker"},
	} {
		job, err := be.svc.Submit(c.ctx, []byte(doc(c.id, c.owner)))
		if err != nil {
			t.Errorf("%s: %v", c.id, err)
			continue
		}
		eq(t, c.id+" owner", job.Owner, c.want)
	}
	for _, c := range []struct {
		ctx       context.Context
		id, owner string
	}{
		{worker, "r1", `"agent:ops"`},
		{worker, "r2", `"user:worker"`},
		{person, "r3", `"agent:worker"`},
		{worker, "r4", `"ops"`},
	} {
		if _, err := be.svc.Submit(c.ctx, []byte(doc(c.id, c.owner))); !isForbidden(err) {
			t.Errorf("%s owner %s: %v, want a refusal", c.id, c.owner, err)
		}
	}
	// The scoped caller still controls its own typed-owner job.
	if _, err := be.svc.Cancel(worker, "s1"); isForbidden(err) {
		t.Errorf("cancel own job: %v", err)
	}
}
