// SPDX-License-Identifier: Apache-2.0
package secretfs

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type call struct {
	args  []string
	stdin []byte
}

func newTestFS(t *testing.T, fail bool) (*FS, *[]call) {
	t.Helper()
	var calls []call
	fs, err := NewWithRunner(filepath.Join(t.TempDir(), "secrets"), func(_ context.Context, args []string, stdin []byte) (string, error) {
		calls = append(calls, call{args: args, stdin: append([]byte(nil), stdin...)})
		if fail {
			return "no capability", errors.New("exit status 1")
		}
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fs, &calls
}

func TestSetup(t *testing.T) {
	fs, calls := newTestFS(t, false)
	files := []domain.SecretFile{{Name: "token", Content: domain.SecretContent("s3cret"), Mode: 0o400, UID: 1000, GID: 1001}}
	dir, err := fs.Setup(context.Background(), "vm1", files)
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(fs.root, "vm1") {
		t.Fatalf("dir = %s", dir)
	}
	if st, err := os.Stat(fs.root); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("root: %v %v", st, err)
	}
	if len(*calls) != 1 || strings.Join((*calls)[0].args, " ") != "mount "+dir {
		t.Fatalf("calls = %v", *calls)
	}
	var in struct {
		Files []helperFile `json:"files"`
	}
	if err := json.Unmarshal((*calls)[0].stdin, &in); err != nil {
		t.Fatal(err)
	}
	if len(in.Files) != 1 || string(in.Files[0].Content) != "s3cret" || in.Files[0].UID != 1000 || in.Files[0].GID != 1001 || in.Files[0].Mode != 0o400 {
		t.Fatalf("helper input = %+v", in)
	}
	// Not a mount point (the fake helper mounts nothing): teardown just
	// removes the directory, without the helper.
	if err := fs.Teardown(context.Background(), "vm1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("dir left: %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("calls = %v", *calls)
	}
	if err := fs.Teardown(context.Background(), "vm1"); err != nil {
		t.Fatalf("teardown without files: %v", err)
	}
}

func TestSetupAllowSwap(t *testing.T) {
	for name, tc := range map[string]struct {
		opts []Option
		want []string
	}{
		"default":    {want: []string{"mount"}},
		"allow swap": {opts: []Option{WithAllowSwap()}, want: []string{"mount", "--allow-swap"}},
	} {
		var got []string
		fs, err := NewWithRunner(filepath.Join(t.TempDir(), "secrets"), func(_ context.Context, args []string, _ []byte) (string, error) {
			got = args
			return "", nil
		}, tc.opts...)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := fs.Setup(context.Background(), "vm1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := append(tc.want, dir); !slices.Equal(got, want) {
			t.Errorf("%s: args = %q, want %q", name, got, want)
		}
	}
}

func TestSetupFailureCleansUp(t *testing.T) {
	fs, _ := newTestFS(t, true)
	_, err := fs.Setup(context.Background(), "vm1", []domain.SecretFile{{Name: "a", Content: domain.SecretContent("canary")}})
	if err == nil || !strings.Contains(err.Error(), "no capability") || strings.Contains(err.Error(), "canary") {
		t.Fatalf("err = %v", err)
	}
	if ids, err := fs.List(); err != nil || len(ids) != 0 {
		t.Fatalf("left behind: %v %v", ids, err)
	}
}

func TestInvalidID(t *testing.T) {
	fs, calls := newTestFS(t, false)
	for _, id := range []string{"", ".", "..", "a/b", "../x"} {
		if _, err := fs.Setup(context.Background(), id, nil); err == nil {
			t.Errorf("%q: want an error", id)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("calls = %v", *calls)
	}
}

func TestInspectAndList(t *testing.T) {
	fs, _ := newTestFS(t, false)
	if _, ok := fs.Inspect("vm1"); ok {
		t.Fatal("inspect without files")
	}
	if _, err := fs.Setup(context.Background(), "vm1", nil); err != nil {
		t.Fatal(err)
	}
	ids, err := fs.List()
	if err != nil || len(ids) != 1 || ids[0] != "vm1" {
		t.Fatalf("list = %v %v", ids, err)
	}
	// A plain directory is not a tmpfs: nothing to adopt.
	if _, ok := fs.Inspect("vm1"); ok {
		t.Fatal("inspect of a directory that is no mount point")
	}
}
