// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/tailscale/hujson"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ACLRule defines a single ordered access control rule in a HuJSON policy document.
type ACLRule struct {
	Action  string   `json:"action"` // "allow" or "deny"
	Src     []string `json:"src"`
	Methods []string `json:"methods"`
	Paths   []string `json:"paths"`
}

// NexusPolicyLimits defines resource caps enforced per principal; see domain.NexusPolicyLimits.
type NexusPolicyLimits = domain.NexusPolicyLimits

// NexusPolicyRule defines capability and resource-quota rules in the "nexus" section of a
// shared permissions.hujson document.
type NexusPolicyRule struct {
	Principals   []string          `json:"principals"`
	Capabilities []string          `json:"capabilities"`
	Limits       NexusPolicyLimits `json:"limits"`
	// VMScope limits the rule's capabilities, where they act on a VM, to some
	// VMs. nil = all VMs.
	VMScope *VMScope `json:"vm_scope,omitempty"`
	// JobScope limits the rule's build:submit to some jobs. nil = all jobs.
	JobScope *JobScope `json:"job_scope,omitempty"`
	// ShareScope limits the rule's host-share:attach to some host shares.
	// nil = all restricted shares.
	ShareScope *ShareScope `json:"share_scope,omitempty"`
	// ImageScope limits the rule's image:import to some image repositories.
	// nil = all repositories.
	ImageScope *ImageScope `json:"image_scope,omitempty"`

	// hardwareFields are the hardware limits the document sets on the rule,
	// also when set to an empty value; see UnmarshalJSON.
	hardwareFields []string
}

// PolicyDocument is the JSON/HuJSON authorization policy configuration.
// Extra top-level keys from shared policy files (e.g., "channels", "hive") are ignored.
type PolicyDocument struct {
	Groups map[string][]string `json:"groups,omitempty"`
	ACLs   []ACLRule           `json:"acls,omitempty"`
	Nexus  []NexusPolicyRule   `json:"nexus,omitempty"`
}

// PolicyEngine evaluates Principals and HTTP requests against an ordered HuJSON ACL table
// and/or shared permissions.hujson "nexus" capability+limit rules.
type PolicyEngine struct {
	groups       map[string]map[string]bool
	memberGroups map[string][]string
	rules        []ACLRule
	nexusRules   []NexusPolicyRule
	// protectedTags are the tags named by any rule's vm_scope.
	protectedTags map[string]bool
	// names are the identities named anywhere in the policy (acl src, nexus
	// principals, group members), to spot the deprecated bare OIDC subject form.
	names map[string]bool
	// raw is the document the engine was parsed from.
	raw []byte
	// warnedBare holds the bare OIDC subjects already warned about.
	warnedBare sync.Map
}

// ParsePolicy parses a HuJSON (comments + trailing commas) policy document into a PolicyEngine.
// raw is not modified.
func ParsePolicy(raw []byte) (*PolicyEngine, error) {
	// hujson.Standardize rewrites its input in place: work on a copy.
	std, err := hujson.Standardize(append([]byte(nil), raw...))
	if err != nil {
		return nil, fmt.Errorf("parse hujson policy: %w", err)
	}
	var doc PolicyDocument
	if err := json.Unmarshal(std, &doc); err != nil {
		return nil, fmt.Errorf("decode policy document: %w", err)
	}
	if err := checkScopeKeys(std); err != nil {
		return nil, err
	}
	if len(doc.ACLs) == 0 && len(doc.Nexus) == 0 {
		return nil, fmt.Errorf("policy document must define at least one acl rule or nexus rule")
	}

	groups := make(map[string]map[string]bool, len(doc.Groups))
	memberGroups := make(map[string][]string)
	for gName, members := range doc.Groups {
		set := make(map[string]bool, len(members))
		for _, m := range members {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			set[m] = true
			memberGroups[m] = append(memberGroups[m], gName)
		}
		groups[gName] = set
	}

	rules := make([]ACLRule, len(doc.ACLs))
	for i, rule := range doc.ACLs {
		act := strings.ToLower(strings.TrimSpace(rule.Action))
		if act != "allow" && act != "deny" {
			return nil, fmt.Errorf("acls[%d].action %q must be allow or deny", i, rule.Action)
		}
		if len(rule.Src) == 0 {
			return nil, fmt.Errorf("acls[%d].src must not be empty", i)
		}
		if len(rule.Methods) == 0 {
			return nil, fmt.Errorf("acls[%d].methods must not be empty", i)
		}
		if len(rule.Paths) == 0 {
			return nil, fmt.Errorf("acls[%d].paths must not be empty", i)
		}
		normMethods := make([]string, len(rule.Methods))
		for j, m := range rule.Methods {
			normMethods[j] = strings.ToUpper(strings.TrimSpace(m))
		}
		rules[i] = ACLRule{
			Action:  act,
			Src:     append([]string(nil), rule.Src...),
			Methods: normMethods,
			Paths:   append([]string(nil), rule.Paths...),
		}
	}

	protectedTags := map[string]bool{}
	nexusRules := make([]NexusPolicyRule, len(doc.Nexus))
	for i, rule := range doc.Nexus {
		if len(rule.Principals) == 0 {
			return nil, fmt.Errorf("nexus[%d].principals must not be empty", i)
		}
		if len(rule.Capabilities) == 0 {
			return nil, fmt.Errorf("nexus[%d].capabilities must not be empty", i)
		}
		if rule.Limits.MaxVMs < 0 || rule.Limits.MaxCores < 0 || rule.Limits.MaxMemoryGiB < 0 || rule.Limits.MaxStorageGiB < 0 || rule.Limits.MaxIdleMinutes < 0 || rule.Limits.MaxDurationMinutes < 0 || rule.Limits.StoppedTTLSec < 0 ||
			rule.Limits.MaxPersistentVMs < 0 || rule.Limits.MaxPersistentCores < 0 || rule.Limits.MaxPersistentMemoryGiB < 0 ||
			rule.Limits.MaxPersistentHardwareVMs < 0 {
			return nil, fmt.Errorf("nexus[%d].limits values must be >= 0", i)
		}
		if err := validateDeviceClasses(rule.Limits); err != nil {
			return nil, fmt.Errorf("nexus[%d].limits.%w", i, err)
		}
		if rule.VMScope != nil {
			if grantsAll(rule) {
				return nil, fmt.Errorf("nexus[%d]: vm_scope cannot limit %s; grant them in a rule of their own", i, unscopedCapabilities)
			}
			for _, tag := range rule.VMScope.Tags {
				protectedTags[tag] = true
			}
		}
		if err := checkJobScope(rule); err != nil {
			return nil, fmt.Errorf("nexus[%d]: %w", i, err)
		}
		if err := checkShareScope(rule); err != nil {
			return nil, fmt.Errorf("nexus[%d]: %w", i, err)
		}
		if err := checkImageScope(rule); err != nil {
			return nil, fmt.Errorf("nexus[%d]: %w", i, err)
		}
		nexusRules[i] = NexusPolicyRule{
			Principals:   append([]string(nil), rule.Principals...),
			Capabilities: append([]string(nil), rule.Capabilities...),
			Limits:       rule.Limits,
			VMScope:      rule.VMScope,
			JobScope:     rule.JobScope,
			ShareScope:   rule.ShareScope,
			ImageScope:   rule.ImageScope,

			hardwareFields: rule.hardwareFields,
		}
	}

	names := map[string]bool{}
	for m := range memberGroups {
		names[m] = true
	}
	for _, rule := range rules {
		for _, src := range rule.Src {
			names[strings.TrimSpace(src)] = true
		}
	}
	for _, rule := range nexusRules {
		for _, pr := range rule.Principals {
			names[strings.TrimSpace(pr)] = true
		}
	}

	pe := &PolicyEngine{
		groups:        groups,
		memberGroups:  memberGroups,
		rules:         rules,
		nexusRules:    nexusRules,
		protectedTags: protectedTags,
		names:         names,
		raw:           append([]byte(nil), raw...),
	}
	if err := pe.checkScopesSparePeers(); err != nil {
		return nil, err
	}
	return pe, nil
}

// LoadPolicyFile reads and parses a HuJSON policy file from disk.
func LoadPolicyFile(filePath string) (*PolicyEngine, error) {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", filePath, err)
	}
	return ParsePolicy(b)
}

// Evaluate checks p attempting method on reqPath using first-match semantics and default deny.
func (e *PolicyEngine) Evaluate(p Principal, method, reqPath string) (allowed bool, reason string) {
	if p.AuthMethod == AuthMethodDevicePeer {
		return false, "device-peer principals are granted nothing by policy"
	}
	if e == nil {
		return true, "no policy configured"
	}
	identities := e.expandIdentities(p)
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	cleanPath := reqPath
	if cleanPath == "" {
		cleanPath = "/"
	}

	if len(e.rules) > 0 {
		for i, rule := range e.rules {
			if !matchSrc(rule.Src, identities) {
				continue
			}
			if !matchMethod(rule.Methods, upperMethod) {
				continue
			}
			if !matchPaths(rule.Paths, cleanPath) {
				continue
			}
			if rule.Action == "allow" {
				return true, fmt.Sprintf("matched acls[%d] allow", i)
			}
			return false, fmt.Sprintf("matched acls[%d] deny", i)
		}
		if len(e.nexusRules) == 0 {
			return false, "default deny: no matching acl rule"
		}
	}

	if p.AuthMethod == "loopback" && p.Subject == "loopback" {
		return true, "loopback principal allowed"
	}
	if p.AuthMethod == "peer_token" {
		return true, "peer token principal allowed"
	}

	caps, allowAnyMatching := capabilitiesForHTTP(upperMethod, cleanPath)
	if allowAnyMatching {
		for i, rule := range e.nexusRules {
			if matchSrc(rule.Principals, identities) && len(rule.Capabilities) > 0 {
				return true, fmt.Sprintf("matched nexus[%d] read", i)
			}
		}
		return false, "default deny: principal matches no nexus rule"
	}
	for _, capName := range caps {
		if ok, why := e.CheckCapability(p, capName); ok {
			return true, why
		}
	}
	return false, fmt.Sprintf("default deny: missing capability %s", strings.Join(caps, " or "))
}

// HasNexusRules reports whether e has any rule in its "nexus" section. Without
// one, capabilities and scopes don't apply and every caller is exempt.
func (e *PolicyEngine) HasNexusRules() bool {
	return e != nil && len(e.nexusRules) > 0
}

// CheckCapability reports whether p is granted capability by the shared "nexus" policy section
// (or by an admin acl rule when only acls are configured). The admin tiers need no list of
// capabilities, so new ones are covered too: "*" and policy:admin grant every capability, and
// policy:delegate every one except "*" and policy:admin (see ruleCapabilityGrants).
func (e *PolicyEngine) CheckCapability(p Principal, capability string) (bool, string) {
	if p.AuthMethod == AuthMethodDevicePeer {
		return false, "device-peer principals are granted nothing by policy"
	}
	if e == nil {
		return true, "no policy configured"
	}
	identities := e.expandIdentities(p)
	want := strings.TrimSpace(capability)
	for i, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		for _, c := range rule.Capabilities {
			if ruleCapabilityGrants(c, want) {
				return true, fmt.Sprintf("matched nexus[%d] capability %q", i, want)
			}
		}
	}
	return false, fmt.Sprintf("default deny: capability %q not granted", want)
}

// ruleCapabilityGrants reports whether a rule listing capability have grants want. policy:delegate
// must never grant "*" or policy:admin: that would make a delegated admin a super-admin.
func ruleCapabilityGrants(have, want string) bool {
	switch have {
	case "*", CapPolicyAdmin:
		return true
	case CapPolicyDelegate:
		return want != "" && !IsProtectedCapability(want)
	}
	return have == want
}

// EffectiveLimits returns the merged NexusPolicyLimits across all matching "nexus" rules for p.
// When multiple rules match p, 0 on a numeric limit wins as unlimited; otherwise the maximum limit
// applies, and AllowRoot is OR'd across matching rules. Device classes merge as a
// union per workload type only (job with job, vm with vm, persistent with persistent).
// Every matching rule grants all hardware while the policy sets no hardware limit at all, and
// so does a "*", policy:admin or policy:delegate rule that sets none itself (see hardwareLimits).
func (e *PolicyEngine) EffectiveLimits(p Principal) (NexusPolicyLimits, bool) {
	if e == nil || len(e.nexusRules) == 0 {
		return domain.OpenLimits(), false
	}
	identities := e.expandIdentities(p)
	return mergeMatchingLimits(e.nexusRules, func(r NexusPolicyRule) bool { return matchSrc(r.Principals, identities) })
}

// mergeMatchingLimits merges the limits of every rule match accepts, as EffectiveLimits
// describes.
func mergeMatchingLimits(rules []NexusPolicyRule, match func(NexusPolicyRule) bool) (NexusPolicyLimits, bool) {
	var (
		matched   bool
		merged    NexusPolicyLimits
		unlimVM   bool
		unlimCPU  bool
		unlimMem  bool
		unlimStg  bool
		unlimIdle bool
		unlimDur  bool
		// Persistent sub-ceiling merges only across rules that allow
		// do-not-reap, so an unrelated rule's unset (0) caps can't lift it.
		persist persistentMerge
		hw      hardwareMerge
	)
	restricted := restrictsHardware(rules)
	for _, rule := range rules {
		if !match(rule) {
			continue
		}
		persist.add(rule.Limits)
		hw.add(hardwareLimits(rule, restricted))
		if !matched {
			matched = true
			merged = rule.Limits
			unlimVM = rule.Limits.MaxVMs == 0
			unlimCPU = rule.Limits.MaxCores == 0
			unlimMem = rule.Limits.MaxMemoryGiB == 0
			unlimStg = rule.Limits.MaxStorageGiB == 0
			unlimIdle = rule.Limits.MaxIdleMinutes == 0
			unlimDur = rule.Limits.MaxDurationMinutes == 0
			continue
		}
		if rule.Limits.AllowRoot {
			merged.AllowRoot = true
		}
		if rule.Limits.StoppedTTLSec > merged.StoppedTTLSec {
			merged.StoppedTTLSec = rule.Limits.StoppedTTLSec
		}
		if unlimVM || rule.Limits.MaxVMs == 0 {
			unlimVM = true
			merged.MaxVMs = 0
		} else if rule.Limits.MaxVMs > merged.MaxVMs {
			merged.MaxVMs = rule.Limits.MaxVMs
		}
		if unlimCPU || rule.Limits.MaxCores == 0 {
			unlimCPU = true
			merged.MaxCores = 0
		} else if rule.Limits.MaxCores > merged.MaxCores {
			merged.MaxCores = rule.Limits.MaxCores
		}
		if unlimMem || rule.Limits.MaxMemoryGiB == 0 {
			unlimMem = true
			merged.MaxMemoryGiB = 0
		} else if rule.Limits.MaxMemoryGiB > merged.MaxMemoryGiB {
			merged.MaxMemoryGiB = rule.Limits.MaxMemoryGiB
		}
		if unlimStg || rule.Limits.MaxStorageGiB == 0 {
			unlimStg = true
			merged.MaxStorageGiB = 0
		} else if rule.Limits.MaxStorageGiB > merged.MaxStorageGiB {
			merged.MaxStorageGiB = rule.Limits.MaxStorageGiB
		}
		if unlimIdle || rule.Limits.MaxIdleMinutes == 0 {
			unlimIdle = true
			merged.MaxIdleMinutes = 0
		} else if rule.Limits.MaxIdleMinutes > merged.MaxIdleMinutes {
			merged.MaxIdleMinutes = rule.Limits.MaxIdleMinutes
		}
		if unlimDur || rule.Limits.MaxDurationMinutes == 0 {
			unlimDur = true
			merged.MaxDurationMinutes = 0
		} else if rule.Limits.MaxDurationMinutes > merged.MaxDurationMinutes {
			merged.MaxDurationMinutes = rule.Limits.MaxDurationMinutes
		}
	}
	persist.apply(&merged)
	hw.apply(&merged)
	return merged, matched
}

// validateDeviceClasses refuses a device class the policy doesn't know, so a
// typo fails the load instead of silently granting nothing.
func validateDeviceClasses(l NexusPolicyLimits) error {
	for _, f := range []struct {
		name    string
		classes []domain.DeviceClass
	}{
		{"job_device_classes", l.JobDeviceClasses},
		{"vm_device_classes", l.VMDeviceClasses},
		{"persistent_device_classes", l.PersistentDeviceClasses},
	} {
		for _, c := range f.classes {
			if !domain.HasDeviceClass(domain.PolicyDeviceClasses, c) {
				return fmt.Errorf("%s: unknown device class %q", f.name, c)
			}
		}
	}
	return nil
}

// hardwareMerge merges the per-class hardware grants. Each list merges only
// with the same list of other rules, so a job grant never widens a VM grant.
// Persistent grants and their cap merge only across rules that allow
// persistent hardware.
type hardwareMerge struct {
	job, vm, persist []domain.DeviceClass
	allowed          bool
	maxVMs           int
	unlimVM          bool
}

func unionClasses(cur []domain.DeviceClass, add []domain.DeviceClass) []domain.DeviceClass {
	for _, c := range add {
		if !domain.HasDeviceClass(cur, c) {
			cur = append(cur, c)
		}
	}
	return cur
}

func (m *hardwareMerge) add(l NexusPolicyLimits) {
	m.job = unionClasses(m.job, l.JobDeviceClasses)
	m.vm = unionClasses(m.vm, l.VMDeviceClasses)
	if !l.AllowPersistentHardware {
		return
	}
	m.persist = unionClasses(m.persist, l.PersistentDeviceClasses)
	if !m.allowed {
		m.allowed = true
		m.maxVMs, m.unlimVM = l.MaxPersistentHardwareVMs, l.MaxPersistentHardwareVMs == 0
		return
	}
	mergeCap(&m.maxVMs, &m.unlimVM, l.MaxPersistentHardwareVMs)
}

func (m *hardwareMerge) apply(l *NexusPolicyLimits) {
	l.JobDeviceClasses, l.VMDeviceClasses = m.job, m.vm
	l.AllowPersistentHardware = m.allowed
	if !m.allowed {
		l.PersistentDeviceClasses, l.MaxPersistentHardwareVMs = nil, 0
		return
	}
	l.PersistentDeviceClasses, l.MaxPersistentHardwareVMs = m.persist, m.maxVMs
}

type persistentMerge struct {
	allowed            bool
	vms, cores, memGiB int
	unlimVM, unlimCPU  bool
	unlimMem           bool
}

func mergeCap(cur *int, unlim *bool, v int) {
	if *unlim || v == 0 {
		*unlim = true
		*cur = 0
	} else if v > *cur {
		*cur = v
	}
}

func (m *persistentMerge) add(l NexusPolicyLimits) {
	if !l.AllowDoNotReap {
		return
	}
	if !m.allowed {
		m.allowed = true
		m.vms, m.cores, m.memGiB = l.MaxPersistentVMs, l.MaxPersistentCores, l.MaxPersistentMemoryGiB
		m.unlimVM, m.unlimCPU, m.unlimMem = l.MaxPersistentVMs == 0, l.MaxPersistentCores == 0, l.MaxPersistentMemoryGiB == 0
		return
	}
	mergeCap(&m.vms, &m.unlimVM, l.MaxPersistentVMs)
	mergeCap(&m.cores, &m.unlimCPU, l.MaxPersistentCores)
	mergeCap(&m.memGiB, &m.unlimMem, l.MaxPersistentMemoryGiB)
}

func (m *persistentMerge) apply(l *NexusPolicyLimits) {
	l.AllowDoNotReap = m.allowed
	if !m.allowed {
		l.MaxPersistentVMs, l.MaxPersistentCores, l.MaxPersistentMemoryGiB = 0, 0, 0
		return
	}
	l.MaxPersistentVMs, l.MaxPersistentCores, l.MaxPersistentMemoryGiB = m.vms, m.cores, m.memGiB
}

func capabilitiesForHTTP(method, reqPath string) (caps []string, allowAnyRead bool) {
	// webhook subscriptions: node:admin for every method, GET included (they hold receivers'
	// URLs and the delivery history)
	if reqPath == "/v1/admin/webhooks" || strings.HasPrefix(reqPath, "/v1/admin/webhooks/") {
		return []string{"node:admin"}, false
	}
	// storage usage (workfort.common.v1.StorageUsage): a read for any caller with a nexus
	// rule; the handler filters buckets by job read access and gives Fort-wide totals only
	// to node:admin
	if (method == http.MethodGet || method == http.MethodHead) && reqPath == "/v1/storage/usage" {
		return nil, true
	}
	// routine node operations: node:operate, without node:admin's configuration powers
	if method == http.MethodPost && isNodeOperateRoute(reqPath) {
		caps := []string{CapNodeOperate, CapNodeAdmin}
		if reqPath == "/v1/admin/reload" {
			// admins of either tier may reload; the handler checks the same
			caps = append(caps, CapPolicyAdmin, CapPolicyDelegate, CapKeyAdmin, CapAdminKeys)
		}
		return caps, false
	}
	// runtime policy: super-admins (policy:admin) and delegated operations admins
	// (policy:delegate, key:admin); the handler enforces the tier boundary
	if reqPath == "/v1/admin/policy" || strings.HasPrefix(reqPath, "/v1/admin/policy/") ||
		reqPath == "/v1/policy/shared" || strings.HasPrefix(reqPath, "/v1/policy/shared/") {
		return []string{CapPolicyAdmin, CapPolicyDelegate, "key:admin", "admin:keys"}, false
	}
	// per-profile build config: build:profile or node:admin (reads too: profiles hold env);
	// the handler refuses build:profile what only node:admin may set
	if reqPath == "/v1/config/builds/profiles" || strings.HasPrefix(reqPath, "/v1/config/builds/profiles/") {
		return []string{CapBuildProfile, "node:admin"}, false
	}
	// operator configuration (the aggregate and every section, reads included: they hold
	// tools, engines, peers, listeners and the build profiles' env): node:admin only, so a
	// job-only client (build:submit) can't read it through the any-capability read rule
	if reqPath == "/v1/config" || strings.HasPrefix(reqPath, "/v1/config/") {
		return []string{"node:admin"}, false
	}
	if strings.HasPrefix(reqPath, "/v1/admin/") || reqPath == "/v1/admin" {
		return []string{"key:admin", "admin:keys", CapPolicyAdmin, CapPolicyDelegate}, false
	}
	// delegated job reads: job:delegated_read (the handler requires it by name, so "*" and
	// node:admin don't imply it)
	if reqPath == "/v1/delegated" || strings.HasPrefix(reqPath, "/v1/delegated/") {
		return []string{CapJobDelegatedRead}, false
	}
	// vmRest is "{id}" or "{id}/{action}". Actions are matched by suffix, not by
	// segment, because reqPath is decoded and a VM name may contain a slash. The
	// method is matched too, so a VM or snapshot named after an action is not
	// mistaken for it.
	vmRest, _ := strings.CutPrefix(reqPath, "/v1/vms/")
	// The path below a preview proxy is the VM's own and may end like any
	// action, so this comes before every suffix match, for every method.
	if IsVMPreviewPath(reqPath) {
		return []string{CapVMPreview, CapNodeAdmin}, false
	}
	if method == http.MethodGet || method == http.MethodHead {
		// Prometheus service discovery and scrapes through Nexus: a
		// metrics-only right, not node:admin.
		if reqPath == "/v1/sd/prometheus" || (vmRest != reqPath && isEndpointMetricsPath(vmRest)) {
			return []string{CapVMMetrics, "node:admin"}, false
		}
		// Both upgrade to a WebSocket that runs commands.
		if vmRest != reqPath && (strings.HasSuffix(vmRest, "/console") || strings.HasSuffix(vmRest, "/exec/stream")) {
			return []string{"vm:exec"}, false
		}
		// Every other read: any nexus rule with a capability, CapVMRead
		// being the explicit read-only one.
		return nil, true
	}
	isVMPost := method == http.MethodPost && vmRest != reqPath
	switch {
	case isVMPost && (strings.HasSuffix(vmRest, "/exec") || strings.HasSuffix(vmRest, "/exec/stream")):
		return []string{"vm:exec"}, false
	case isVMPost && strings.HasSuffix(vmRest, "/heartbeat"):
		return []string{"vm:launch", "vm:exec"}, false
	case method == http.MethodDelete && vmRest != reqPath && strings.HasSuffix(vmRest, "/hold") &&
		!strings.HasSuffix(strings.TrimSuffix(vmRest, "/hold"), "/snapshots"):
		// Releasing a hold is like a start, not a delete. A snapshot named
		// "hold" is still deleted with vm:delete.
		return []string{"vm:launch"}, false
	case method == http.MethodDelete && vmRest != reqPath && isExecTokensPath(vmRest):
		// Revoking exec tokens is for who launched the VM, not a delete.
		return []string{"vm:launch"}, false
	case method == http.MethodPost && reqPath == "/v1/keyed/vms":
		return []string{"vm:launch"}, false
	case method == http.MethodPost && strings.HasPrefix(reqPath, "/v1/keyed/vms/") && strings.HasSuffix(reqPath, "/conditional-delete"):
		return []string{"vm:delete"}, false
	case reqPath == "/v1/keyed/drives" || strings.HasPrefix(reqPath, "/v1/keyed/drives/"):
		return []string{"drive:create"}, false
	case method == http.MethodPut && strings.HasPrefix(reqPath, "/v1/vms/") && strings.HasSuffix(reqPath, "/owner"):
		// Reassigning a VM's owner is for operators only.
		return []string{"node:admin"}, false
	case method == http.MethodDelete && (strings.HasPrefix(reqPath, "/v1/vms/") || reqPath == "/v1/vms"):
		return []string{"vm:delete"}, false
	case reqPath == "/v1/vms" || strings.HasPrefix(reqPath, "/v1/vms/"):
		return []string{"vm:launch"}, false
	case strings.HasPrefix(reqPath, "/v1/drive-snapshots/") && (method == http.MethodDelete || method == http.MethodPatch):
		// Deleting a drive snapshot or changing its expiry is for snapshot
		// admins only; taking and restoring one is a drive change.
		return []string{CapDriveSnapshotAdmin, "node:admin"}, false
	case reqPath == "/v1/drive-snapshots" || strings.HasPrefix(reqPath, "/v1/drive-snapshots/"):
		return []string{"drive:create"}, false
	case reqPath == "/v1/drive-snapshot-schedules" || strings.HasPrefix(reqPath, "/v1/drive-snapshot-schedules/"):
		// Changing snapshot schedules is for snapshot admins only.
		return []string{CapDriveSnapshotAdmin, "node:admin"}, false
	case method == http.MethodPut && strings.HasPrefix(reqPath, "/v1/drives/") && strings.HasSuffix(reqPath, "/snapshot-space"):
		// A drive's snapshot space is for snapshot admins only. Drive names
		// hold no slash, so the suffix is the action.
		return []string{CapDriveSnapshotAdmin, "node:admin"}, false
	case reqPath == "/v1/drives" || strings.HasPrefix(reqPath, "/v1/drives/"):
		return []string{"drive:create"}, false
	case method == http.MethodPost && reqPath == "/v1/devices":
		// Defining a host device chooses the host path: node admins only.
		// Attaching an already-defined one needs device:attach.
		return []string{"node:admin"}, false
	case reqPath == "/v1/devices" || strings.HasPrefix(reqPath, "/v1/devices/"):
		return []string{"device:attach"}, false
	case strings.HasPrefix(reqPath, "/v1/peer/remote-devices/"):
		// Peer-only remote device routes: the handlers admit only cluster
		// peers (cluster:peers mTLS or the peer token) and re-evaluate the
		// forwarded caller themselves, never device:use or device:attach.
		return nil, true
	case strings.HasPrefix(reqPath, "/v1/remote-devices/") && strings.HasSuffix(reqPath, "/lease") &&
		strings.Count(reqPath, "/") == 4:
		// Leasing, extending and ending a lease: a device's owner may lend,
		// extend and take back its own device without device:use, so the
		// handlers check device:use, device:attach and node:admin themselves.
		return nil, true
	case strings.HasPrefix(reqPath, "/v1/remote-devices/") && strings.HasSuffix(reqPath, "/session-grants") &&
		strings.Count(reqPath, "/") == 4:
		// Who may use a session-only device is its owner's alone to read and
		// change, with or without device:use: the handlers check that.
		return nil, true
	case reqPath == "/v1/remote-devices" || strings.HasPrefix(reqPath, "/v1/remote-devices/"):
		return []string{"device:use", "device:attach"}, false
	case method == http.MethodPost && (reqPath == "/v1/images/import" || reqPath == "/v1/images/pull" || reqPath == "/v1/images/sync"):
		// Loading images: image:import, which an image_scope limits to some
		// repositories (the handlers check the scope); node:admin as before.
		return []string{CapImageImport, "node:admin"}, false
	case reqPath == "/v1/jobs" || strings.HasPrefix(reqPath, "/v1/jobs/") || strings.HasPrefix(reqPath, "/v1/bundles"):
		return []string{"build:submit"}, false
	case reqPath == "/v1/templates" || strings.HasPrefix(reqPath, "/v1/templates/") || reqPath == "/v1/networks" || strings.HasPrefix(reqPath, "/v1/networks/"):
		return []string{"vm:launch", "node:admin"}, false
	default:
		return []string{"node:admin"}, false
	}
}

// nodeOperateRoutes are the routine node operations node:operate allows (POST only): a daemon
// restart, a config reload, cordon/uncordon and drain. Every other node, config, storage,
// cluster and daemon-stop route stays node:admin only.
var nodeOperateRoutes = map[string]bool{
	"/v1/daemon/restart": true,
	"/v1/admin/reload":   true,
	"/v1/node/cordon":    true,
	"/v1/node/drain":     true,
}

// isNodeOperateRoute reports whether reqPath is one of nodeOperateRoutes.
func isNodeOperateRoute(reqPath string) bool { return nodeOperateRoutes[reqPath] }

func (e *PolicyEngine) expandIdentities(p Principal) map[string]bool {
	ids := map[string]bool{}
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			ids[s] = true
		}
	}
	oidc := p.IsOIDC()
	switch {
	case oidc:
		// A person is "oidc:<subject>" and never matches a bare agent or peer
		// name, except by the deprecated bare form for a provider-assigned subject.
		add(p.Identity())
		if p.LegacyBareSubject() {
			bare := strings.TrimSpace(p.Subject)
			add(bare)
			e.warnBareSubject(bare)
		}
	case p.AuthMethod == "mtls" && strings.HasPrefix(strings.TrimSpace(p.Subject), OIDCIdentityPrefix):
		// A certificate never names a person.
	default:
		add(p.Subject)
	}
	add(p.Email)
	if p.PeerID != "" && !oidc && !strings.HasPrefix(p.PeerID, OIDCIdentityPrefix) {
		add(p.PeerID)
		add("peer:" + p.PeerID)
	}
	// Expand policy groups matching any known identity (supporting both "admin" and "group:admin").
	addGroup := func(gName string) {
		gName = strings.TrimSpace(gName)
		if gName == "" {
			return
		}
		add(gName)
		if strings.HasPrefix(gName, "group:") {
			add(strings.TrimPrefix(gName, "group:"))
		} else {
			add("group:" + gName)
		}
	}
	for _, g := range p.Groups {
		if oidc && reservedTokenGroup(g) {
			continue
		}
		addGroup(g)
	}
	for gName, members := range e.groups {
		for id := range ids {
			if members[id] {
				addGroup(gName)
				break
			}
		}
	}
	for id := range ids {
		for _, gName := range e.memberGroups[id] {
			addGroup(gName)
		}
	}
	return ids
}

// warnBareSubject logs once per subject that the policy names an OIDC person
// by the bare subject, which is deprecated in favour of "oidc:<subject>".
func (e *PolicyEngine) warnBareSubject(subject string) {
	if e == nil || !e.names[subject] {
		return
	}
	if _, seen := e.warnedBare.LoadOrStore(subject, true); seen {
		return
	}
	slog.Warn("policy names an OIDC user by the bare subject, which is deprecated: write it as \""+OIDCIdentityPrefix+"<subject>\"", "subject", subject, "use", OIDCIdentityPrefix+subject)
}

func matchSrc(patterns []string, identities map[string]bool) bool {
	for _, pat := range patterns {
		if pat == "*" || identities[pat] {
			return true
		}
	}
	return false
}

func matchMethod(methods []string, method string) bool {
	for _, m := range methods {
		if m == "*" || m == method {
			return true
		}
	}
	return false
}

func matchPaths(patterns []string, reqPath string) bool {
	for _, pat := range patterns {
		if matchPath(pat, reqPath) {
			return true
		}
	}
	return false
}

func matchPath(pattern, reqPath string) bool {
	if pattern == "*" || pattern == "/*" {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/") {
			return true
		}
	}
	if pattern == reqPath {
		return true
	}
	ok, _ := path.Match(pattern, reqPath)
	return ok
}

// CapVMMetrics allows Prometheus service discovery (GET /v1/sd/prometheus) and
// scraping VMs' metrics endpoints through Nexus
// (GET /v1/vms/{id}/endpoints/{name}/metrics), and nothing else.
const CapVMMetrics = domain.CapVMMetrics

// CapVMPreview allows requests of any method, WebSockets included, to VMs'
// preview endpoints through Nexus
// (/v1/vms/{id}/endpoints/{name}/proxy/{path...}), and nothing else.
const CapVMPreview = domain.CapVMPreview

// IsVMPreviewPath reports whether the decoded path reqPath is
// /v1/vms/{id}/endpoints/{name}/proxy or below it. It matches by position:
// neither a VM nor an endpoint name can hold a slash, and a looser match would
// let vm:preview through to other routes whose last name holds an escaped one.
func IsVMPreviewPath(reqPath string) bool {
	segs := strings.SplitN(reqPath, "/", 8) // "", v1, vms, id, endpoints, name, proxy[, path]
	return len(segs) >= 7 && segs[0] == "" && segs[1] == "v1" && segs[2] == "vms" && segs[3] != "" &&
		segs[4] == "endpoints" && segs[5] != "" && segs[6] == "proxy"
}

// CapVMRead is the read-only right for listing and reading VMs
// (GET /v1/vms, GET /v1/vms/{id}), endpoints included. It gives no write,
// exec, console, logs or endpoint-metrics access, and env stays hidden unless
// the caller also has vm:launch or vm:exec for the VM. Like any nexus
// capability it also passes the HTTP check for other read-only GETs (not admin
// paths), where each handler's own scope rules apply. Any nexus rule with at
// least one capability may read VMs too; vm:read names that right explicitly
// for read-only callers such as endpoint registries.
const CapVMRead = "vm:read"

// isEndpointMetricsPath reports whether vmRest ("{id}/...") is
// "{id}/endpoints/{name}/metrics". The path is decoded, so the VM or endpoint
// name may seem to hold a slash; any such path takes the metrics right.
func isEndpointMetricsPath(vmRest string) bool {
	rest, ok := strings.CutSuffix(vmRest, "/metrics")
	if !ok {
		return false
	}
	i := strings.LastIndex(rest, "/endpoints/")
	return i > 0 && rest[i+len("/endpoints/"):] != ""
}

// GrantsAnyCapability reports whether p may use a route needing one of caps, the way Evaluate
// decides after the acls: true without a policy or without a "nexus" section (capabilities
// don't apply), for the loopback principal and peer-token principals, and otherwise only when
// a nexus rule grants p one of caps. Services use it to apply a route's capability to
// equivalent interfaces (such as MCP tools) that the HTTP check doesn't cover.
func (e *PolicyEngine) GrantsAnyCapability(p Principal, caps ...string) bool {
	if p.AuthMethod == AuthMethodDevicePeer {
		return false
	}
	if e == nil || len(e.nexusRules) == 0 {
		return true
	}
	if (p.AuthMethod == "loopback" && p.Subject == "loopback") || p.AuthMethod == "peer_token" {
		return true
	}
	for _, c := range caps {
		if ok, _ := e.CheckCapability(p, c); ok {
			return true
		}
	}
	return false
}

// CapJobReadAll grants read-only access to every ordinary job on this node: details, list
// entries, renders, logs, files and artifacts, whoever submitted them. It gives no submit,
// cancel, requeue or other job control. Without it (or node:admin) a caller reads only the
// jobs it submitted itself when a policy is in force.
const CapJobReadAll = "job:read_all"

// Job read scopes and project binding (README, "Who reads a job"). Every one of these is
// explicit-only: a rule grants it only by its exact name, never through "*", node:admin,
// policy:admin or policy:delegate.
const (
	// CapJobDelegatedRead lets a trusted service (for example service-flow) read a job for a
	// viewer through POST /v1/delegated/jobs/{id}/{read,log,artifact}.
	CapJobDelegatedRead = "job:delegated_read"
	// CapJobAssertProject lets a trusted service bind a job it submits for others to any Hive
	// project that exists (SubmitJobRequest.hive_project_id).
	CapJobAssertProject = "job:assert_project"
	// CapJobSubmitProjectPrefix + "<hive_project_id>" lets a caller bind the jobs it submits
	// to that project. A caller holding one is project-bound: it must name a project.
	CapJobSubmitProjectPrefix = "job:submit:project:"
	// CapJobReadProjectPrefix + "<hive_project_id>" reads (only reads) the project's jobs.
	CapJobReadProjectPrefix = "job:read:project:"
	// CapJobReadTeamPrefix + "<team id or slug>" reads (only reads) the jobs of the projects
	// that team owns now, as Hive's team directory says.
	CapJobReadTeamPrefix = "job:read:team:"
)

// explicitOnlyCapability reports whether c is granted only by its exact name.
func explicitOnlyCapability(c string) bool {
	return c == CapJobDelegatedRead || c == CapJobAssertProject || strings.HasPrefix(c, CapJobSubmitProjectPrefix) ||
		strings.HasPrefix(c, CapJobReadProjectPrefix) || strings.HasPrefix(c, CapJobReadTeamPrefix)
}

// GrantsExplicitCapability reports whether a nexus rule grants p capability c by its exact
// name ("*", policy:admin and policy:delegate do not count). True without a policy or without a "nexus" section (capabilities
// don't apply) and for the loopback principal; false for device and token peers.
func (e *PolicyEngine) GrantsExplicitCapability(p Principal, c string) bool {
	if p.AuthMethod == AuthMethodDevicePeer || p.AuthMethod == "peer_token" {
		return false
	}
	if e == nil || len(e.nexusRules) == 0 {
		return true
	}
	if p.AuthMethod == "loopback" && p.Subject == "loopback" {
		return true
	}
	want := strings.TrimSpace(c)
	identities := e.expandIdentities(p)
	for _, rule := range e.nexusRules {
		if matchSrc(rule.Principals, identities) && grantsCapability(rule, want) {
			return true
		}
	}
	return false
}

// ExplicitCapabilitiesWithPrefix lists the explicit-only capabilities starting with prefix
// that nexus rules grant p by name. Nil without a policy or nexus rules.
func (e *PolicyEngine) ExplicitCapabilitiesWithPrefix(p Principal, prefix string) []string {
	if e == nil || len(e.nexusRules) == 0 || p.AuthMethod == AuthMethodDevicePeer {
		return nil
	}
	identities := e.expandIdentities(p)
	var out []string
	for _, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		for _, c := range rule.Capabilities {
			if c = strings.TrimSpace(c); strings.HasPrefix(c, prefix) && explicitOnlyCapability(c) && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// isExecTokensPath reports whether vmRest is "{id}/exec-tokens" or
// "{id}/exec-tokens/{token_id}", and not a snapshot that has that name.
func isExecTokensPath(vmRest string) bool {
	id, rest, ok := strings.Cut(vmRest, "/exec-tokens")
	return ok && (rest == "" || rest[0] == '/') && !strings.Contains(id+"/", "/snapshots/")
}
