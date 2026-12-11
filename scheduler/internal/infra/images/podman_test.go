// SPDX-License-Identifier: Apache-2.0
package images_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/images"
)

func fakePodman(t *testing.T) (binPath, logPath string) {
	t.Helper()
	dir := t.TempDir()
	binPath = filepath.Join(dir, "podman")
	logPath = filepath.Join(dir, "calls.log")
	script := `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "` + logPath + `"
case "${1:-}" in
  images)
    echo '[{"Id":"sha256:abc123","Names":["ghcr.io/example/runtime:1.0"],"Size":1048576,"CreatedAt":"2026-01-01T00:00:00Z"}]'
    ;;
  image)
    if [ "${2:-}" = "inspect" ]; then
      ref="${5:-}"
      if [ "$ref" = "missing:latest" ]; then
        echo "Error: missing:latest: image not known" >&2
        exit 125
      fi
      echo '[{"Id":"sha256:abc123","RepoTags":["'"$ref"'"],"Size":1048576,"Created":"2026-01-01T00:00:00Z"}]'
    fi
    ;;
  pull)
    echo "sha256:abc123"
    ;;
  save)
    printf 'TAR-ARCHIVE:%s' "${4:-}"
    ;;
  load)
    cat >/dev/null
    echo "Loaded image: ghcr.io/example/runtime:1.0"
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binPath, logPath
}

func TestPodmanImageManager(t *testing.T) {
	binPath, logPath := fakePodman(t)
	mgr := images.NewPodman(binPath)
	ctx := context.Background()

	list, err := mgr.ListImages(ctx)
	if err != nil {
		t.Fatalf("ListImages: %v", err)
	}
	if len(list) != 1 || list[0].Ref != "ghcr.io/example/runtime:1.0" || list[0].SizeBytes != 1048576 {
		t.Fatalf("ListImages unexpected: %+v", list)
	}

	_, found, err := mgr.InspectImage(ctx, "missing:latest")
	if err != nil {
		t.Fatalf("InspectImage missing err: %v", err)
	}
	if found {
		t.Fatal("expected missing:latest not to be found")
	}

	pulled, err := mgr.PullImage(ctx, "ghcr.io/example/runtime:1.0")
	if err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	if pulled.Ref != "ghcr.io/example/runtime:1.0" || pulled.ID != "sha256:abc123" || pulled.Source != "registry" {
		t.Fatalf("PullImage unexpected: %+v", pulled)
	}

	var buf bytes.Buffer
	if err := mgr.ExportImage(ctx, "ghcr.io/example/runtime:1.0", &buf); err != nil {
		t.Fatalf("ExportImage: %v", err)
	}
	if buf.String() != "TAR-ARCHIVE:ghcr.io/example/runtime:1.0" {
		t.Fatalf("ExportImage output = %q", buf.String())
	}

	if err := mgr.ExportImage(ctx, "missing:latest", &buf); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ExportImage missing err = %v, want ErrNotFound", err)
	}

	imported, err := mgr.ImportImage(ctx, strings.NewReader("TAR-ARCHIVE:bytes"))
	if err != nil {
		t.Fatalf("ImportImage: %v", err)
	}
	if imported.Ref != "ghcr.io/example/runtime:1.0" || imported.ID != "sha256:abc123" || imported.Source != "import" {
		t.Fatalf("ImportImage unexpected: %+v", imported)
	}

	for _, bad := range []string{"", "--help", "../escape", "bad ref with spaces"} {
		if _, err := mgr.PullImage(ctx, bad); !errors.Is(err, rootdomain.ErrValidation) {
			t.Fatalf("PullImage(%q) err = %v, want ErrValidation", bad, err)
		}
	}

	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "pull --quiet ghcr.io/example/runtime:1.0") {
		t.Fatalf("calls log missing pull: %s", string(calls))
	}
}
