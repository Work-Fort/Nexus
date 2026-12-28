// SPDX-License-Identifier: Apache-2.0

// Package archtest enforces the hexagonal import boundaries of the repository: domain
// packages depend on nothing outside the standard library (and, for the scheduler, only
// inward on the root domain and the labels package), and the application/service layers
// reach adapters only through ports.
package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/Work-Fort/Nexus"

// repoRoot is the module root relative to this package's directory (go test runs in it).
const repoRoot = "../.."

// infraAllowlist lists the existing production imports of adapter packages from
// internal/app and scheduler/internal/service, keyed "<file>|<import path>". They are the
// adapters still to be moved behind ports (Slice 2 of the hexagonal audit,
// doc_4c1f6b0a5dfc420e). This list may only shrink: a new file or a new adapter import
// in these layers fails the test. Remove an entry when its import goes away (the test
// also fails on stale entries so the list stays exact).
var infraAllowlist = map[string]bool{
	"internal/app/backup.go|github.com/Work-Fort/Nexus/internal/infra/auth":                                  true,
	"internal/app/device_check.go|github.com/Work-Fort/Nexus/internal/infra/cdi":                             true,
	"internal/app/drive_clone.go|github.com/Work-Fort/Nexus/internal/infra/auth":                             true,
	"internal/app/drive_scope.go|github.com/Work-Fort/Nexus/internal/infra/auth":                             true,
	"internal/app/drive_snapshot_schedules.go|github.com/Work-Fort/Nexus/internal/infra/auth":                true,
	"internal/app/drive_snapshot_space.go|github.com/Work-Fort/Nexus/internal/infra/auth":                    true,
	"internal/app/drive_snapshots.go|github.com/Work-Fort/Nexus/internal/infra/auth":                         true,
	"internal/app/keyed.go|github.com/Work-Fort/Nexus/internal/infra/auth":                                   true,
	"internal/app/migrate.go|github.com/Work-Fort/Nexus/internal/infra/transport":                            true,
	"internal/app/quota.go|github.com/Work-Fort/Nexus/internal/infra/auth":                                   true,
	"internal/app/share_access.go|github.com/Work-Fort/Nexus/internal/infra/auth":                            true,
	"internal/app/vm_endpoints.go|github.com/Work-Fort/Nexus/internal/infra/auth":                            true,
	"internal/app/vm_interrupt.go|github.com/Work-Fort/Nexus/internal/infra/auth":                            true,
	"internal/app/vm_logs.go|github.com/Work-Fort/Nexus/internal/infra/vmlog":                                true,
	"internal/app/vm_scope.go|github.com/Work-Fort/Nexus/internal/infra/auth":                                true,
	"internal/app/vm_service.go|github.com/Work-Fort/Nexus/internal/infra/auth":                              true,
	"internal/app/vm_service.go|github.com/Work-Fort/Nexus/internal/infra/transport":                         true,
	"scheduler/internal/service/api_keys.go|github.com/Work-Fort/Nexus/internal/infra/auth":                  true,
	"scheduler/internal/service/api_keys.go|github.com/Work-Fort/Nexus/internal/infra/consensus":             true,
	"scheduler/internal/service/build_profiles.go|github.com/Work-Fort/Nexus/internal/infra/auth":            true,
	"scheduler/internal/service/bundles.go|github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles":      true,
	"scheduler/internal/service/cloud_pools.go|github.com/Work-Fort/Nexus/internal/infra/consensus":          true,
	"scheduler/internal/service/image_scope.go|github.com/Work-Fort/Nexus/internal/infra/auth":               true,
	"scheduler/internal/service/job_scope.go|github.com/Work-Fort/Nexus/internal/infra/auth":                 true,
	"scheduler/internal/service/link_health.go|github.com/Work-Fort/Nexus/internal/infra/consensus":          true,
	"scheduler/internal/service/link_health.go|github.com/Work-Fort/Nexus/internal/infra/transport":          true,
	"scheduler/internal/service/node_control.go|github.com/Work-Fort/Nexus/internal/infra/artifacts":         true,
	"scheduler/internal/service/node_control.go|github.com/Work-Fort/Nexus/internal/infra/consensus":         true,
	"scheduler/internal/service/node_control.go|github.com/Work-Fort/Nexus/internal/infra/interactive":       true,
	"scheduler/internal/service/node_control.go|github.com/Work-Fort/Nexus/internal/infra/storage":           true,
	"scheduler/internal/service/node_control.go|github.com/Work-Fort/Nexus/internal/infra/transport":         true,
	"scheduler/internal/service/node_control.go|github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles": true,
	"scheduler/internal/service/policy.go|github.com/Work-Fort/Nexus/internal/infra/auth":                    true,
	"scheduler/internal/service/policy.go|github.com/Work-Fort/Nexus/internal/infra/consensus":               true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/internal/infra/artifacts":              true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/internal/infra/auth":                   true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/internal/infra/consensus":              true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/internal/infra/interactive":            true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/internal/infra/storage":                true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/internal/infra/transport":              true,
	"scheduler/internal/service/service.go|github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles":      true,
}

type goFile struct {
	path    string // slash-separated, relative to the module root
	imports []string
	test    bool
}

// walkGo parses the imports of every Go file under dir (relative to the repo root),
// non-recursively when flat is set.
func walkGo(t *testing.T, dir string, flat bool) []goFile {
	t.Helper()
	root := filepath.Join(repoRoot, filepath.FromSlash(dir))
	var out []goFile
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (flat || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		gf := goFile{path: filepath.ToSlash(rel), test: strings.HasSuffix(p, "_test.go")}
		for _, im := range f.Imports {
			v, err := strconv.Unquote(im.Path.Value)
			if err != nil {
				return err
			}
			gf.imports = append(gf.imports, v)
		}
		out = append(out, gf)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	if len(out) == 0 {
		t.Fatalf("no Go files under %s: the boundary test is looking in the wrong place", dir)
	}
	return out
}

// stdlib reports whether an import path belongs to the standard library (its first
// element has no dot).
func stdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

func TestNothingGoesAroundThePorts(t *testing.T) {
	t.Run("internal/domain is stdlib only", func(t *testing.T) {
		for _, f := range walkGo(t, "internal/domain", false) {
			if f.test {
				continue
			}
			for _, im := range f.imports {
				if !stdlib(im) && !strings.HasPrefix(im, module+"/internal/domain") {
					t.Errorf("%s imports %s: internal/domain may only import the standard library", f.path, im)
				}
			}
		}
	})

	t.Run("scheduler/internal/domain imports inward only", func(t *testing.T) {
		allowed := []string{module + "/internal/domain", module + "/scheduler/internal/domain", module + "/scheduler/internal/labels"}
		for _, f := range walkGo(t, "scheduler/internal/domain", false) {
			if f.test {
				continue
			}
		next:
			for _, im := range f.imports {
				if stdlib(im) {
					continue
				}
				for _, a := range allowed {
					if im == a || strings.HasPrefix(im, a+"/") {
						continue next
					}
				}
				t.Errorf("%s imports %s: scheduler/internal/domain may only import the standard library, internal/domain and scheduler/internal/labels", f.path, im)
			}
		}
	})

	t.Run("app and service layers reach adapters through ports", func(t *testing.T) {
		infra := []string{module + "/internal/infra", module + "/scheduler/internal/infra"}
		seen := map[string]bool{}
		for _, dir := range []string{"internal/app", "scheduler/internal/service"} {
			for _, f := range walkGo(t, dir, false) {
				if f.test {
					// Tests may open in-memory adapters (see .golangci.yml depguard).
					continue
				}
				for _, im := range f.imports {
					isInfra := false
					for _, p := range infra {
						if im == p || strings.HasPrefix(im, p+"/") {
							isInfra = true
						}
					}
					if !isInfra {
						continue
					}
					key := f.path + "|" + im
					if !infraAllowlist[key] {
						t.Errorf("%s imports adapter %s: depend on a port in the domain instead", f.path, im)
						continue
					}
					seen[key] = true
				}
			}
		}
		var stale []string
		for k := range infraAllowlist {
			if !seen[k] {
				stale = append(stale, k)
			}
		}
		sort.Strings(stale)
		for _, k := range stale {
			t.Errorf("stale allowlist entry %q: the import is gone, remove it from infraAllowlist", k)
		}
	})
}

// TestMain keeps the test independent of where go test is started from by checking the
// repository root is where we expect it.
func TestMain(m *testing.M) {
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		panic("archtest: cannot find go.mod at " + repoRoot + ": " + err.Error())
	}
	os.Exit(m.Run())
}
