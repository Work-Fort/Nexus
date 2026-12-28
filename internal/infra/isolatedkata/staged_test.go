// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeSink struct {
	receipt   string
	found     bool
	lookupErr error
	uploaded  []byte
	keys      []string
}

func (s *fakeSink) Lookup(context.Context, string, string, string) (string, bool, error) {
	return s.receipt, s.found, s.lookupErr
}
func (s *fakeSink) Upload(_ context.Context, _, key, digest string, r io.Reader) (string, error) {
	b, err := io.ReadAll(r)
	s.uploaded = b
	s.keys = append(s.keys, key)
	return `{"type":"blob-store","ref":"r1","digest":"` + digest + `"}`, err
}

func stageOne(t *testing.T) (*Launcher, string, string) {
	t.Helper()
	ctx := context.Background()
	l, _, _ := newTest(t, "qemu", passVerify)
	sb, err := l.Launch(ctx, "job-1", "g-1", step, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	digest, err := sb.Output(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return l, digest, filepath.Join(l.cfg.StagedRoot, "job-1", "g-1.tar")
}

func TestStagedArchiveSurvivesTeardownAndCleanup(t *testing.T) {
	ctx := context.Background()
	l, digest, path := stageOne(t)
	ents, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(ents) != 1 {
		t.Fatalf("staged dir %v %v", ents, err)
	}
	o := Ops{L: l, Verifier: &fakeVerifier{ok: true}}
	if ok, err := o.Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := o.CleanOrphans(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("staged archive removed", err)
	}
	// after teardown the upload still works, located by (job, generation)
	s := &fakeSink{}
	o.Sink = s
	r, err := o.ReconcileUpload(ctx, "job-1", "g-1", "k", digest)
	if err != nil || !strings.Contains(r, digest) || len(s.uploaded) == 0 || len(s.keys) != 1 || s.keys[0] != "k" {
		t.Fatalf("upload %q %v %v", r, err, s.keys)
	}
	for range 2 { // missing is not an error
		if err := o.DiscardStaged(ctx, "job-1", "g-1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("job dir kept", err)
	}
	if _, err := o.Upload(ctx, "job-1", "g-1", "k", digest); err == nil {
		t.Fatal("missing archive must fail closed")
	}
}

func TestReconcileUpload(t *testing.T) {
	ctx := context.Background()
	l, digest, path := stageOne(t)
	if _, err := (Ops{L: l}).ReconcileUpload(ctx, "job-1", "g-1", "k", digest); err == nil {
		t.Fatal("no sink must fail closed")
	}
	s := &fakeSink{found: true, receipt: `{"digest":"` + digest + `"}`}
	o := Ops{L: l, Sink: s}
	if r, err := o.ReconcileUpload(ctx, "job-1", "g-1", "k", digest); err != nil || r != s.receipt {
		t.Fatal(r, err)
	}
	s.receipt = `{"digest":"` + strings.Repeat("cd", 32) + `"}`
	if _, err := o.ReconcileUpload(ctx, "job-1", "g-1", "k", digest); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	s.found, s.lookupErr = false, errors.New("sink down")
	if _, err := o.ReconcileUpload(ctx, "job-1", "g-1", "k", digest); !errors.Is(err, s.lookupErr) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil || len(s.uploaded) != 0 {
		t.Fatal("archive touched after lookup error", err)
	}
	s.lookupErr = nil
	for _, bad := range [][2]string{{"..", "g-1"}, {"a/b", "g-1"}, {"", "g-1"}, {"job-1", "../x"}} {
		if _, err := o.ReconcileUpload(ctx, bad[0], bad[1], "k", digest); err == nil {
			t.Fatal("accepted", bad)
		}
		if err := o.DiscardStaged(ctx, bad[0], bad[1]); err == nil {
			t.Fatal("discard accepted", bad)
		}
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := o.ReconcileUpload(ctx, "job-1", "g-1", "k", digest); err == nil || len(s.keys) != 0 {
		t.Fatal("tampered archive uploaded", err)
	}
}

func TestNewRequiresStagedRootOutsideScratch(t *testing.T) {
	d := t.TempDir()
	for _, staged := range []string{"", d, filepath.Join(d, "staged")} {
		if _, err := New(Config{NetNS: &fakeNetNS{}, Runtime: &fakeRuntime{}, ScratchRoot: d, StagedRoot: staged}); err == nil {
			t.Fatalf("staged root %q accepted", staged)
		}
	}
}

func TestCleanOrphansUnprovableOwnership(t *testing.T) {
	ctx := context.Background()
	cases := map[string]IsolatedContainer{
		"no label":     {ID: "nexus-iso-x"},
		"bad label":    {ID: "nexus-iso-x", Labels: map[string]string{LabelGeneration: "Bad/Gen"}},
		"id mismatch":  {ID: "other-id", Labels: map[string]string{LabelGeneration: "g-1"}},
		"scratch name": {},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l, rt, _ := newTest(t, "qemu", passVerify)
			v := &fakeVerifier{ok: true}
			bad := filepath.Join(l.cfg.ScratchRoot, "Bad_Name")
			if c.ID == "" {
				if err := os.Mkdir(bad, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				rt.isolated = []IsolatedContainer{c}
			}
			err := Ops{L: l, Verifier: v}.CleanOrphans(ctx)
			if err == nil || !strings.Contains(err.Error(), "unprovable ownership") {
				t.Fatal(err)
			}
			if c.ID == "" {
				if _, err := os.Stat(bad); !os.IsNotExist(err) {
					t.Fatal("kept", err)
				}
				return
			}
			if len(rt.deleted) != 1 || rt.deleted[0] != c.ID || len(v.targets) != 1 || v.targets[0].SnapshotKey != c.ID {
				t.Fatalf("deleted %v verified %+v", rt.deleted, v.targets)
			}
		})
	}
}

// CleanStaged removes temp files and archives outside the keep set, keeps the rest.
func TestCleanStaged(t *testing.T) {
	ctx := context.Background()
	l, _, kept := stageOne(t)
	root := l.cfg.StagedRoot
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	abandoned := filepath.Join(root, "job-2", "g-2.tar")
	tmpFile := filepath.Join(root, "job-1", ".tmp-123")
	tmpDir := filepath.Join(root, "job-1", ".tmp-456", "archive.tar")
	mk(abandoned)
	mk(tmpFile)
	mk(tmpDir)
	keep := func(id, gen string) bool { return id == "job-1" && gen == "g-1" }
	if err := (Ops{L: l}).CleanStaged(ctx, keep); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatal("kept archive removed", err)
	}
	for _, p := range []string{abandoned, filepath.Dir(abandoned), tmpFile, filepath.Dir(tmpDir)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s not removed", p)
		}
	}
	// done with its receipt: no longer kept, so removed with its job dir
	if err := (Ops{L: l}).CleanStaged(ctx, func(string, string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(kept)); !os.IsNotExist(err) {
		t.Fatal("verified-complete archive kept")
	}
	if err := (Ops{L: l}).CleanStaged(ctx, nil); err == nil {
		t.Fatal("nil keep set accepted")
	}
}
