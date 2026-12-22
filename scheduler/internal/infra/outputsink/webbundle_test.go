// SPDX-License-Identifier: Apache-2.0
package outputsink

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestParseWebBundleTarget(t *testing.T) {
	p, a, err := ParseWebBundleTarget("Proj-1/my.app_2")
	if err != nil || p != "Proj-1" || a != "my.app_2" {
		t.Fatalf("got %q %q %v", p, a, err)
	}
	for _, bad := range []string{"", "p", "/a", "p/", "p/a/b", "-p/a", "p/.a", "p a/b", "p/" + strings.Repeat("a", 129)} {
		if _, _, err := ParseWebBundleTarget(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func upload(root string, files []domain.SinkFile) domain.OutputUpload {
	return domain.OutputUpload{Sink: domain.OutputSink{Type: WebBundleType, Target: "p/a"},
		JobID: "j", SourceSHA: "abc", Owner: "user:user-1", Root: root, Files: files}
}

// The uploader maps the job's outputs to bundle files under the artifacts root, fills the
// launch defaults and maps Combine's receipt to the generic one; uploading the same job
// again (a stop between the upload and the job's end) returns the same receipt.
func TestWebBundleUploadsOutputs(t *testing.T) {
	f, c, r := setup(t)
	root := filepath.Dir(r.Files[0].Abs)
	var files []domain.SinkFile
	for _, rf := range r.Files {
		files = append(files, domain.SinkFile{Path: "web/" + rf.Path, Artifact: domain.Artifact{Name: rf.Path, Bytes: rf.Size, SHA256: rf.SHA256}})
	}
	s := WebBundle{Client: c}
	first, err := s.UploadOutputs(context.Background(), upload(root, files))
	if err != nil {
		t.Fatal(err)
	}
	if first != (domain.OutputSinkReceipt{Type: WebBundleType, Ref: "p/a@abc", Digest: "d"}) {
		t.Fatalf("receipt: %+v", first)
	}
	d := f.declared
	if d.GetProjectId() != "p" || d.GetAppId() != "a" || d.GetJobId() != "j" || d.GetSourceSha() != "abc" {
		t.Fatalf("begin: %v", d)
	}
	l := d.GetManifest().GetLaunch()
	if l.GetEntryPoint() != "index.html" || l.GetTitle() != "a" || len(d.GetManifest().GetFiles()) != 3 ||
		!strings.HasPrefix(d.GetManifest().GetFiles()[0].GetPath(), "web/") {
		t.Fatalf("declared: %v", d)
	}
	second, err := s.UploadOutputs(context.Background(), upload(root, files))
	if err != nil || second != first || f.calls["complete"] != 1 {
		t.Fatalf("resume: %v %+v calls %v", err, second, f.calls)
	}
}

// The launch file at the bundle root is read and not uploaded; a bad one is refused.
func TestWebBundleLaunchFile(t *testing.T) {
	f, c, r := setup(t)
	root := filepath.Dir(r.Files[0].Abs)
	launch := []byte(`{"entry_point":"index.html","title":"My App","controls":[{"input":"Arrows","action":"Move"}]}`)
	if err := os.WriteFile(filepath.Join(root, WebBundleLaunchFile), launch, 0o600); err != nil {
		t.Fatal(err)
	}
	files := []domain.SinkFile{
		{Path: "index.html", Artifact: domain.Artifact{Name: "index.html", Bytes: r.Files[0].Size, SHA256: r.Files[0].SHA256}},
		{Path: WebBundleLaunchFile, Artifact: domain.Artifact{Name: WebBundleLaunchFile, Bytes: int64(len(launch))}},
	}
	s := WebBundle{Client: c}
	if _, err := s.UploadOutputs(context.Background(), upload(root, files)); err != nil {
		t.Fatal(err)
	}
	if l := f.declared.GetManifest().GetLaunch(); l.GetTitle() != "My App" || len(l.GetControls()) != 1 || len(f.declared.GetManifest().GetFiles()) != 1 {
		t.Fatalf("declared: %v", f.declared)
	}
	if err := os.WriteFile(filepath.Join(root, WebBundleLaunchFile), []byte(`[1]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var e *Error
	if _, err := s.UploadOutputs(context.Background(), upload(root, files)); !errors.As(err, &e) || e.Code != "invalid_bundle" {
		t.Fatalf("bad launch: %v", err)
	}
}

// A bad target is never passed on to Combine.
func TestWebBundleBadTarget(t *testing.T) {
	f, c, r := setup(t)
	u := upload(filepath.Dir(r.Files[0].Abs), nil)
	u.Sink.Target = "p/a/b"
	var e *Error
	if _, err := (WebBundle{Client: c}).UploadOutputs(context.Background(), u); !errors.As(err, &e) || !e.Terminal || len(f.calls) != 0 {
		t.Fatalf("err = %v calls %v", err, f.calls)
	}
}

func TestUploadOwner(t *testing.T) {
	for in, want := range map[string][2]string{"user:u1": {"user", "u1"}, "agent:a1": {"agent", "a1"}} {
		o, err := uploadOwner(in)
		if err != nil || o.GetKind() != want[0] || o.GetId() != want[1] {
			t.Errorf("%q: %v %v", in, o, err)
		}
	}
	// Never guessed: an owner without a kind is refused as invalid_owner.
	for _, in := range []string{"", "flow", "team:x", "agent:", "user"} {
		var e *Error
		if _, err := uploadOwner(in); !errors.As(err, &e) || e.Code != "invalid_owner" || !e.Terminal {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// fakeUploader is a second, unrelated sink type: the registry and the submit check are
// generic over types.
type fakeUploader struct{ got []domain.OutputUpload }

func (f *fakeUploader) UploadOutputs(_ context.Context, u domain.OutputUpload) (domain.OutputSinkReceipt, error) {
	f.got = append(f.got, u)
	return domain.OutputSinkReceipt{Type: "blob-store", Ref: "obj/" + u.JobID, Digest: "x"}, nil
}

func TestRegistryDispatchesByType(t *testing.T) {
	blob := &fakeUploader{}
	reg := Registry{"blob-store": blob}
	u := domain.OutputUpload{Sink: domain.OutputSink{Type: "blob-store", Target: "s3://bucket/prefix"}, JobID: "j1"}
	got, err := reg.UploadOutputs(context.Background(), u)
	if err != nil || got.Ref != "obj/j1" || len(blob.got) != 1 || blob.got[0].Sink.Target != "s3://bucket/prefix" {
		t.Fatalf("got %+v %v", got, err)
	}
	u.Sink.Type = WebBundleType // registered as a type, but no uploader on this machine
	var e *Error
	if _, err := reg.UploadOutputs(context.Background(), u); !errors.As(err, &e) || !e.Terminal {
		t.Fatalf("missing uploader: %v", err)
	}
}
