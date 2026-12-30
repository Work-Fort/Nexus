// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"github.com/tailscale/hujson"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/vmguard"
)

type policyTestCase struct {
	Name       string   `json:"name"`
	Username   string   `json:"username"`
	Groups     []string `json:"groups"`
	Capability string   `json:"capability"`
	Method     string   `json:"method"`
	Path       string   `json:"path"`
	VMs        *int     `json:"vms"`
	Cores      *int     `json:"cores"`
	MemoryGiB  *int     `json:"memory_gib"`
	StorageGiB *int     `json:"storage_gib"`
	// JobDeviceClasses, VMDeviceClasses and PersistentDeviceClasses ask
	// whether the limits grant these hardware classes to jobs, regular VMs
	// and persistent (do-not-reap) VMs respectively.
	JobDeviceClasses        []domain.DeviceClass `json:"job_device_classes"`
	VMDeviceClasses         []domain.DeviceClass `json:"vm_device_classes"`
	PersistentDeviceClasses []domain.DeviceClass `json:"persistent_device_classes"`
	// AllowRoot and AllowDoNotReap ask whether the limits grant creating a
	// VM with allow_root: true, or tagged do-not-reap / reserve-memory.
	AllowRoot      *bool `json:"allow_root"`
	AllowDoNotReap *bool `json:"allow_do_not_reap"`
	// VM asks about an action on a VM with this owner and these tags. Without
	// it, a capability limited by a vm_scope counts as granted.
	VM     *policyTestVM `json:"vm"`
	Expect string        `json:"expect"`
}

type policyTestVM struct {
	Owner string   `json:"owner"`
	Tags  []string `json:"tags"`
}

func newPolicyCmd() *cobra.Command {
	none := func(*cobra.Command, []string) error { return nil }
	policyCmd := &cobra.Command{
		Use:               "policy",
		Short:             "Validate shared Nexus HuJSON policy and test expectations",
		PersistentPreRunE: none,
	}

	checkCmd := &cobra.Command{
		Use:               "check POLICY_FILE [TESTS_FILE]",
		Short:             "Validate POLICY_FILE (and optionally run assertions in TESTS_FILE)",
		Args:              cobra.RangeArgs(1, 2),
		PersistentPreRunE: none,
		RunE: func(cmd *cobra.Command, args []string) error {
			testsFile := ""
			if len(args) == 2 {
				testsFile = args[1]
			}
			return runPolicyCheck(args[0], testsFile, cmd.OutOrStdout())
		},
	}

	policyCmd.AddCommand(checkCmd)
	return policyCmd
}

func runPolicyCheck(policyPath, testsPath string, out io.Writer) error {
	pe, err := auth.LoadPolicyFile(policyPath)
	if err != nil {
		return err
	}
	if testsPath == "" {
		_, _ = fmt.Fprintf(out, "ok: %s is valid\n", policyPath)
		return nil
	}
	raw, err := os.ReadFile(testsPath)
	if err != nil {
		return fmt.Errorf("read policy tests %q: %w", testsPath, err)
	}
	std, err := hujson.Standardize(raw)
	if err != nil {
		return fmt.Errorf("parse hujson policy tests %q: %w", testsPath, err)
	}
	var doc struct {
		Tests []policyTestCase `json:"tests"`
	}
	dec := json.NewDecoder(bytes.NewReader(std))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("decode policy tests %q: %w", testsPath, err)
	}
	if len(doc.Tests) == 0 {
		return fmt.Errorf("policy tests %q contains no tests", testsPath)
	}

	failures := 0
	for i, tc := range doc.Tests {
		allowed, reason := evalPolicyTestCase(pe, tc)
		got := "deny"
		if allowed {
			got = "allow"
		}
		if got != tc.Expect {
			failures++
			_, _ = fmt.Fprintf(out, "FAIL [%d] %s: expect=%s got=%s (%s)\n", i, tc.Name, tc.Expect, got, reason)
		} else {
			_, _ = fmt.Fprintf(out, "PASS [%d] %s\n", i, tc.Name)
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d policy test(s) failed", failures)
	}
	_, _ = fmt.Fprintf(out, "ok: %d policy test(s) passed\n", len(doc.Tests))
	return nil
}

func evalPolicyTestCase(pe *auth.PolicyEngine, tc policyTestCase) (bool, string) {
	p := auth.Principal{
		Subject:    tc.Username,
		AuthMethod: "apikey",
		Groups:     tc.Groups,
	}
	if tc.Capability != "" {
		ok, why := pe.CheckCapability(p, tc.Capability)
		if !ok {
			return false, why
		}
	} else if tc.Method != "" || tc.Path != "" {
		ok, why := pe.Evaluate(p, tc.Method, tc.Path)
		if !ok {
			return false, why
		}
	}

	if tc.VM != nil {
		access := pe.VMActionAccess(p, tc.Capability)
		if tc.Capability == "" {
			access, _ = vmguard.ParseRoute(tc.Method, tc.Path).Access(pe, p)
		}
		if !access.Allows(tc.VM.Owner, tc.VM.Tags) {
			return false, "the VM is outside the caller's vm_scope"
		}
	}

	if tc.VMs != nil || tc.Cores != nil || tc.MemoryGiB != nil || tc.StorageGiB != nil ||
		tc.JobDeviceClasses != nil || tc.VMDeviceClasses != nil || tc.PersistentDeviceClasses != nil ||
		tc.AllowRoot != nil || tc.AllowDoNotReap != nil {
		lim, matched := pe.EffectiveLimits(p)
		if !matched {
			return false, "no matching nexus rule for resource limits"
		}
		if tc.VMs != nil && lim.MaxVMs > 0 && *tc.VMs > lim.MaxVMs {
			return false, fmt.Sprintf("vms %d exceeds limit %d", *tc.VMs, lim.MaxVMs)
		}
		if tc.Cores != nil && lim.MaxCores > 0 && *tc.Cores > lim.MaxCores {
			return false, fmt.Sprintf("cores %d exceeds limit %d", *tc.Cores, lim.MaxCores)
		}
		if tc.MemoryGiB != nil && lim.MaxMemoryGiB > 0 && *tc.MemoryGiB > lim.MaxMemoryGiB {
			return false, fmt.Sprintf("memory_gib %d exceeds limit %d", *tc.MemoryGiB, lim.MaxMemoryGiB)
		}
		if tc.StorageGiB != nil && lim.MaxStorageGiB > 0 && *tc.StorageGiB > lim.MaxStorageGiB {
			return false, fmt.Sprintf("storage_gib %d exceeds limit %d", *tc.StorageGiB, lim.MaxStorageGiB)
		}
		if c := domain.MissingDeviceClass(lim.JobDeviceClasses, tc.JobDeviceClasses); c != "" {
			return false, fmt.Sprintf("job device class %q not granted by policy limits", c)
		}
		if c := domain.MissingDeviceClass(lim.VMDeviceClasses, tc.VMDeviceClasses); c != "" {
			return false, fmt.Sprintf("vm device class %q not granted by policy limits", c)
		}
		if len(tc.PersistentDeviceClasses) > 0 && !lim.AllowPersistentHardware {
			return false, "allow_persistent_hardware not granted by policy limits"
		}
		if c := domain.MissingDeviceClass(lim.PersistentDeviceClasses, tc.PersistentDeviceClasses); c != "" {
			return false, fmt.Sprintf("persistent device class %q not granted by policy limits", c)
		}
		if tc.AllowRoot != nil && *tc.AllowRoot && !lim.AllowRoot {
			return false, "allow_root not granted by policy limits"
		}
		if tc.AllowDoNotReap != nil && *tc.AllowDoNotReap && !lim.AllowDoNotReap {
			return false, "allow_do_not_reap not granted by policy limits"
		}
	}
	return true, "allowed"
}
