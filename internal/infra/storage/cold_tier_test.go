// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var coldKinds = map[string]bool{"raw": false, "zstd": true}

func newColdStore(t *testing.T, dir string, compress bool) *POSIXColdDriveStore {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := InitPOSIXColdDriveStore(dir); err != nil {
		t.Fatal(err)
	}
	s, err := NewPOSIXColdDriveStore(dir, compress)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// coldData returns n pseudo-random bytes.
func coldData(seed byte, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

func putCold(t *testing.T, s *POSIXColdDriveStore, id string, data []byte) {
	t.Helper()
	size, sum, err := s.PutStream(context.Background(), id, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("PutStream: %v", err)
	}
	want := sha256.Sum256(data)
	if size != int64(len(data)) || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("PutStream = %d, %s; want %d, %x", size, sum, len(data), want)
	}
}

func readCold(s *POSIXColdDriveStore, id string) ([]byte, error) {
	rc, _, err := s.GetStream(context.Background(), id)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func checkCold(t *testing.T, s *POSIXColdDriveStore, id string, want []byte) {
	t.Helper()
	got, err := readCold(s, id)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stream differs: %d bytes, want %d", len(got), len(want))
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Name() != ColdStoreMarker {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestColdStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	for name, compress := range coldKinds {
		t.Run(name, func(t *testing.T) {
			s := newColdStore(t, filepath.Join(t.TempDir(), "cold"), compress)
			exists := func(want bool) {
				t.Helper()
				got, err := s.Exists(ctx, "drv-1")
				if err != nil || got != want {
					t.Fatalf("Exists = %v, %v; want %v", got, err, want)
				}
			}
			exists(false)
			// Random data plus a compressible run, then the empty stream.
			data := append(coldData(1, 3<<20), make([]byte, 2<<20)...)
			for _, d := range [][]byte{data, {}} {
				putCold(t, s, "drv-1", d)
				exists(true)
				checkCold(t, s, "drv-1", d)
			}
			if err := s.DeleteStream(ctx, "drv-1"); err != nil {
				t.Fatal(err)
			}
			exists(false)
			if names := dirNames(t, s.Dir()); len(names) != 0 {
				t.Fatalf("left after delete: %v", names)
			}
		})
	}
}

func TestColdStoreReplaceOtherKind(t *testing.T) {
	dir := t.TempDir()
	zst, raw := newColdStore(t, dir, true), newColdStore(t, dir, false)
	for i, s := range []*POSIXColdDriveStore{zst, raw, zst} {
		data := coldData(byte(i), 1<<20)
		putCold(t, s, "drv-1", data)
		checkCold(t, s, "drv-1", data)
		suffix := coldSuffixRaw
		if s.compress {
			suffix = coldSuffixZstd
		}
		want := []string{"drv-1" + suffix, "drv-1" + coldSuffixSum}
		slices.Sort(want)
		if got := dirNames(t, dir); !slices.Equal(got, want) {
			t.Fatalf("files = %v, want %v", got, want)
		}
	}
}

func TestColdStoreFailedPut(t *testing.T) {
	broken := errors.New("source broke")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, compress := range coldKinds {
		t.Run(name, func(t *testing.T) {
			s := newColdStore(t, t.TempDir(), compress)
			fail := func(ctx context.Context, want error) {
				t.Helper()
				src := io.MultiReader(bytes.NewReader(coldData(2, 2<<20)), iotest.ErrReader(broken))
				if _, _, err := s.PutStream(ctx, "drv-1", src); !errors.Is(err, want) {
					t.Fatalf("PutStream error = %v, want %v", err, want)
				}
			}
			fail(context.Background(), broken)
			fail(cancelled, context.Canceled)
			if names := dirNames(t, s.Dir()); len(names) != 0 {
				t.Fatalf("left after failed puts: %v", names)
			}

			old := coldData(3, 1<<20)
			putCold(t, s, "drv-1", old)
			before := dirNames(t, s.Dir())
			fail(context.Background(), broken)
			fail(cancelled, context.Canceled)
			if got := dirNames(t, s.Dir()); !slices.Equal(got, before) {
				t.Fatalf("files = %v, want %v", got, before)
			}
			checkCold(t, s, "drv-1", old)
		})
	}
}

func TestColdStoreCorruption(t *testing.T) {
	flip := func(b []byte) []byte { b[len(b)/2] ^= 0xff; return b }
	truncate := func(b []byte) []byte { return b[:len(b)/2] }
	for name, compress := range coldKinds {
		suffix := coldSuffixRaw
		if compress {
			suffix = coldSuffixZstd
		}
		for _, c := range []struct {
			name, suffix string
			damage       func([]byte) []byte
		}{
			{"flipped byte", suffix, flip},
			{"truncated", suffix, truncate},
			{"bad header", suffix, func(b []byte) []byte { b[0] ^= 0xff; return b }},
			{"wrong digest", coldSuffixSum, func([]byte) []byte { return []byte(strings.Repeat("0", 64) + "\n") }},
			{"malformed digest", coldSuffixSum, truncate},
			{"non-hex digest", coldSuffixSum, func([]byte) []byte { return []byte(strings.Repeat("z", 64)) }},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				s := newColdStore(t, t.TempDir(), compress)
				putCold(t, s, "drv-1", coldData(4, 2<<20))
				p := s.path("drv-1", c.suffix)
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, c.damage(b), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := readCold(s, "drv-1"); !errors.Is(err, ErrColdChecksum) {
					t.Fatalf("read error = %v, want ErrColdChecksum", err)
				}
			})
		}
	}
}

func TestColdStoreBadIDs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s := newColdStore(t, filepath.Join(root, "cold"), false)
	for _, id := range []string{"../x", "a/b", "", ".hidden", "..", "a..b"} {
		_, _, putErr := s.PutStream(ctx, id, strings.NewReader("x"))
		_, _, getErr := s.GetStream(ctx, id)
		delErr := s.DeleteStream(ctx, id)
		_, existsErr := s.Exists(ctx, id)
		for op, err := range map[string]error{"put": putErr, "get": getErr, "delete": delErr, "exists": existsErr} {
			if !errors.Is(err, domain.ErrValidation) {
				t.Errorf("%s %q: error = %v, want ErrValidation", op, id, err)
			}
		}
	}
	if got := dirNames(t, root); !slices.Equal(got, []string{"cold"}) {
		t.Errorf("files outside the store: %v", got)
	}
}

func TestColdStoreMissing(t *testing.T) {
	ctx := context.Background()
	s := newColdStore(t, t.TempDir(), false)
	if err := s.DeleteStream(ctx, "drv-none"); err != nil {
		t.Errorf("DeleteStream missing = %v, want nil", err)
	}
	if _, _, err := s.GetStream(ctx, "drv-none"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("GetStream missing = %v, want ErrNotFound", err)
	}
}

// Without its marker (an unmounted network directory, say) the store
// refuses to write, and neither the constructor nor init creates the
// directory.
func TestColdStoreNeedsMarker(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	missing := filepath.Join(root, "not-mounted")
	s, err := NewPOSIXColdDriveStore(missing, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitPOSIXColdDriveStore(missing); err == nil {
		t.Fatal("init of a missing directory succeeded")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("directory was created: %v", err)
	}
	if err := s.Ready(ctx); !errors.Is(err, ErrColdStoreNotReady) {
		t.Fatalf("Ready = %v, want ErrColdStoreNotReady", err)
	}

	// An existing but unmarked directory: no writes.
	if err := os.Mkdir(missing, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutStream(ctx, "drv-1", strings.NewReader("x")); !errors.Is(err, ErrColdStoreNotReady) {
		t.Fatalf("PutStream unmarked = %v, want ErrColdStoreNotReady", err)
	}
	if names := dirNames(t, missing); len(names) != 0 {
		t.Fatalf("wrote into an unmarked directory: %v", names)
	}
	if err := InitPOSIXColdDriveStore(missing); err != nil {
		t.Fatal(err)
	}
	if err := InitPOSIXColdDriveStore(missing); err != nil { // idempotent
		t.Fatal(err)
	}
	if err := s.Ready(ctx); err != nil {
		t.Fatalf("Ready after init: %v", err)
	}
	putCold(t, s, "drv-1", []byte("x"))
}

func TestColdStoreRemoveTemp(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := newColdStore(t, dir, false)
	putCold(t, s, "drv-1", []byte("keep"))
	for _, n := range []string{".drv-1.tmp-123", ".drv-1.sum-456", ".drv-2.tmp-789"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RemoveTemp(ctx, "drv-1"); err != nil {
		t.Fatal(err)
	}
	want := []string{".drv-2.tmp-789", "drv-1" + coldSuffixRaw, "drv-1" + coldSuffixSum}
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	checkCold(t, s, "drv-1", []byte("keep"))
	if err := s.RemoveTemp(ctx, "../x"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("RemoveTemp bad id = %v", err)
	}
}
