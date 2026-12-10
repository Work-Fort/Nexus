// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestExpandJobGroup_MatrixShardsAndTargetSubgraph(t *testing.T) {
	t.Parallel()
	spec := JobGroupSpec{
		GroupID:        "grp1",
		Owner:          "alice",
		RepoURL:        "https://example.org/app.git",
		Commit:         "deadbeef",
		ToolchainImage: "reg/app@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		TargetTasks:    []string{"package"},
		Tasks: []MiseTaskNode{
			{Name: "fmt", Nexus: MiseTaskNexusConfig{MemoryGiB: 2}},
			{
				Name:    "test",
				Depends: []string{"fmt"},
				Nexus: MiseTaskNexusConfig{
					MemoryGiB: 4,
					Shards:    2,
					Matrix:    map[string][]string{"os": {"linux", "alpine"}},
				},
			},
			{Name: "package", Depends: []string{"test"}, Nexus: MiseTaskNexusConfig{MemoryGiB: 4}},
			{Name: "unrelated", Nexus: MiseTaskNexusConfig{MemoryGiB: 2}},
		},
	}

	plan, err := ExpandJobGroup(spec)
	if err != nil {
		t.Fatalf("ExpandJobGroup: %v", err)
	}
	// fmt (1) + test (2 os * 2 shards = 4) + package (1) = 6 jobs; unrelated excluded.
	if len(plan.Jobs) != 6 {
		t.Fatalf("expanded %d jobs, want 6: %+v", len(plan.Jobs), plan.Jobs)
	}
	if _, hasUnrelated := plan.ByID["grp1.unrelated"]; hasUnrelated {
		t.Fatal("unrelated task should be excluded when TargetTasks is set")
	}
	pkg := plan.ByID["grp1.package"]
	if len(pkg.DependsOn) != 4 {
		t.Fatalf("package deps = %v, want 4 expanded test instances", pkg.DependsOn)
	}

	// Unknown target rejects.
	spec.TargetTasks = []string{"missing"}
	if _, err := ExpandJobGroup(spec); !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("unknown target err = %v, want ErrValidation", err)
	}
}
