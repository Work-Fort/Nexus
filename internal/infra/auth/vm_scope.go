// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

const (
	capNodeAdmin = "node:admin"
	capVMLaunch  = "vm:launch"
	capVMExec    = "vm:exec"
	// CapVMLogs allows reading a VM's main-process output and nothing else.
	CapVMLogs = domain.CapVMLogs

	ownerSelf = "self"
)

// CapVMPrivileged allows giving a VM more rights than usual: init mode without
// Kata, and nested containers. It is needed in addition to vm:launch. Check it
// with VMGrantedAccess, as having no rule that grants it must refuse.
const CapVMPrivileged = domain.CapVMPrivileged

// CapVMNestedContainers allows nested containers in a Kata VM only, without
// the rest of CapVMPrivileged. Check it with VMGrantedAccess too.
const CapVMNestedContainers = domain.CapVMNestedContainers

// VMScope limits a nexus rule to some VMs. A VM is in scope when it carries any
// of Tags, or when Owner is "self" and the caller owns it.
type VMScope struct {
	Tags  []string `json:"tags,omitempty"`
	Owner string   `json:"owner,omitempty"`
}

// UnmarshalJSON rejects anything but a scope that names VMs, so that a mistake
// never reads as "all VMs".
func (s *VMScope) UnmarshalJSON(raw []byte) error {
	var in struct {
		Tags  *[]string `json:"tags"`
		Owner *string   `json:"owner"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("vm_scope: %w", err)
	}
	if in.Tags == nil && in.Owner == nil {
		return errors.New("vm_scope must set tags or owner")
	}
	var out VMScope
	if in.Tags != nil {
		if len(*in.Tags) == 0 {
			return errors.New("vm_scope.tags must not be empty")
		}
		for _, tag := range *in.Tags {
			if err := nxid.ValidateName(tag); err != nil {
				return fmt.Errorf("vm_scope.tags: invalid tag %q: %w", tag, err)
			}
		}
		out.Tags = *in.Tags
	}
	if in.Owner != nil {
		if *in.Owner != ownerSelf {
			return fmt.Errorf("vm_scope.owner %q must be %q", *in.Owner, ownerSelf)
		}
		out.Owner = ownerSelf
	}
	*s = out
	return nil
}

// checkScopeKeys rejects a null vm_scope, job_scope or share_scope, and scope keys that are
// misspelled or in the wrong place. Decoding would ignore them and leave the
// rule unscoped.
func checkScopeKeys(std []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(std, &top); err != nil {
		return fmt.Errorf("decode policy document: %w", err)
	}
	for _, key := range []string{"job_scope", "share_scope", "image_scope"} {
		if _, ok := top[key]; ok {
			return fmt.Errorf("%s belongs in a nexus rule, not at the top level", key)
		}
	}
	var doc struct {
		ACLs  []map[string]json.RawMessage `json:"acls"`
		Nexus []map[string]json.RawMessage `json:"nexus"`
	}
	if err := json.Unmarshal(std, &doc); err != nil {
		return fmt.Errorf("decode policy document: %w", err)
	}
	check := func(where string, obj map[string]json.RawMessage, allowed bool) error {
		for key, val := range obj {
			if !strings.Contains(strings.ToLower(key), "scope") {
				continue
			}
			if !allowed || (key != "vm_scope" && key != "job_scope" && key != "share_scope" && key != "image_scope") {
				return fmt.Errorf("%s: unknown key %q (vm_scope, job_scope, share_scope and image_scope belong in a nexus rule)", where, key)
			}
			if string(bytes.TrimSpace(val)) == "null" {
				return fmt.Errorf("%s: %s must not be null", where, key)
			}
		}
		return nil
	}
	for i, rule := range doc.ACLs {
		if err := check(fmt.Sprintf("acls[%d]", i), rule, false); err != nil {
			return err
		}
	}
	for i, rule := range doc.Nexus {
		where := fmt.Sprintf("nexus[%d]", i)
		if err := check(where, rule, true); err != nil {
			return err
		}
		for key, val := range rule {
			if !strings.EqualFold(key, "limits") {
				continue
			}
			var limits map[string]json.RawMessage
			if err := json.Unmarshal(val, &limits); err != nil {
				return fmt.Errorf("%s.limits: %w", where, err)
			}
			if err := check(where+".limits", limits, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// VMAccess is the set of VMs a caller may act on. The zero value is no VM.
type VMAccess struct {
	all     bool
	subject string // non-empty: VMs this subject owns
	tags    map[string]bool
}

// AllVMs is access to every VM.
func AllVMs() VMAccess { return VMAccess{all: true} }

// All reports whether a covers every VM.
func (a VMAccess) All() bool { return a.all }

// Allows reports whether a covers a VM with this owner and these tags.
func (a VMAccess) Allows(owner string, tags []string) bool {
	if a.all || (a.subject != "" && strings.TrimSpace(owner) == a.subject) {
		return true
	}
	return slices.ContainsFunc(tags, a.NamesTag)
}

// NamesTag reports whether a covers VMs because they carry tag.
func (a VMAccess) NamesTag(tag string) bool { return a.tags[tag] }

// unscopedCapabilities names, for errors, the capabilities grantsAll looks for.
const unscopedCapabilities = `"*", "` + capNodeAdmin + `", "` + CapPolicyAdmin + `" or "` + CapPolicyDelegate + `"`

// grantsAll reports whether rule reaches every VM, drive, host share, image and job, which no
// scope can limit: it grants "*", node:admin, or an admin tier (policy:admin, policy:delegate).
func grantsAll(rule NexusPolicyRule) bool {
	return slices.ContainsFunc(rule.Capabilities, func(c string) bool {
		return c == "*" || c == capNodeAdmin || c == CapPolicyAdmin || c == CapPolicyDelegate
	})
}

// checkScopesSparePeers rejects a scope on a rule that matches every cluster
// peer. It would limit the requests that hosts forward to each other, whose
// callers the forwarding host has already checked.
func (e *PolicyEngine) checkScopesSparePeers() error {
	anyPeer := e.expandIdentities(Principal{AuthMethod: "mtls", Groups: []string{groupClusterPeers}})
	for i, rule := range e.nexusRules {
		if (rule.VMScope == nil && rule.JobScope == nil && rule.ShareScope == nil && rule.ImageScope == nil) || !matchSrc(rule.Principals, anyPeer) {
			continue
		}
		key := "vm_scope"
		switch {
		case rule.VMScope != nil:
		case rule.JobScope != nil:
			key = "job_scope"
		case rule.ImageScope != nil:
			key = "image_scope"
		default:
			key = "share_scope"
		}
		return fmt.Errorf("nexus[%d]: %s cannot limit \"*\" or %q, which match every cluster peer; name the identities or a group of them", i, key, groupClusterPeers)
	}
	return nil
}

// hasScopedRule reports whether a rule for which scoped is true matches p.
func (e *PolicyEngine) hasScopedRule(p Principal, scoped func(NexusPolicyRule) bool) bool {
	identities := e.expandIdentities(p)
	return slices.ContainsFunc(e.nexusRules, func(rule NexusPolicyRule) bool {
		return scoped(rule) && matchSrc(rule.Principals, identities)
	})
}

// scopeExempt reports whether scopes do not apply to p at all: the local host,
// cluster peers, and everyone when the policy has no nexus rules. Any client
// certificate without the agent suffix counts as a peer, so one that a rule for
// which scoped is true matches is not exempt.
func (e *PolicyEngine) scopeExempt(p Principal, scoped func(NexusPolicyRule) bool) bool {
	if e == nil || len(e.nexusRules) == 0 {
		return true
	}
	switch p.AuthMethod {
	case "loopback":
		return p.Subject == "loopback"
	case "peer_token":
		return true
	case "mtls":
		// Agent certificates carry no peer ID.
		return p.PeerID != "" && !e.hasScopedRule(p, scoped)
	}
	return false
}

// vmAccess combines the rules that grant p any of caps. Each rule contributes
// only its own scope. scoped reports whether any rule matching p has a vm_scope,
// and granted whether any rule grants one of caps.
func (e *PolicyEngine) vmAccess(p Principal, caps []string) (a VMAccess, granted, scoped bool) {
	if e.scopeExempt(p, func(rule NexusPolicyRule) bool { return rule.VMScope != nil }) {
		return AllVMs(), true, false
	}
	identities := e.expandIdentities(p)
	for _, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		if grantsAll(rule) {
			return AllVMs(), true, false
		}
		scoped = scoped || rule.VMScope != nil
		if !slices.ContainsFunc(caps, func(c string) bool { return slices.Contains(rule.Capabilities, c) }) {
			continue
		}
		granted = true
		if rule.VMScope == nil {
			a.all = true
			continue
		}
		if rule.VMScope.Owner == ownerSelf {
			a.subject = strings.TrimSpace(p.Subject)
		}
		for _, tag := range rule.VMScope.Tags {
			if a.tags == nil {
				a.tags = map[string]bool{}
			}
			a.tags[tag] = true
		}
	}
	return a, granted, scoped
}

// VMGrantedAccess returns the VMs on which nexus rules grant p any of caps.
func (e *PolicyEngine) VMGrantedAccess(p Principal, caps ...string) VMAccess {
	a, _, _ := e.vmAccess(p, caps)
	return a
}

// VMActionAccess returns the VMs on which p may perform an action that needs any
// of caps, once the request itself was admitted. It differs from
// VMGrantedAccess for a caller that no rule limits with a vm_scope and that no
// rule grants caps: an acl rule admitted it, and that covers all VMs.
func (e *PolicyEngine) VMActionAccess(p Principal, caps ...string) VMAccess {
	a, granted, scoped := e.vmAccess(p, caps)
	if !granted && !scoped {
		return AllVMs()
	}
	return a
}

// VMExecAccess returns the VMs in which p may run commands, for a request that
// was admitted as something else. ref is the VM as the request names it.
func (e *PolicyEngine) VMExecAccess(p Principal, ref string) VMAccess {
	if ok, _ := e.Evaluate(p, http.MethodPost, "/v1/vms/"+ref+"/exec"); !ok {
		return VMAccess{}
	}
	return e.VMActionAccess(p, capVMExec)
}

// VMLaunchAccess returns the VMs that p may start, stop or change, for a
// request that was admitted as something else (rolling back a drive attached
// to them). ref is the VM as the request names it.
func (e *PolicyEngine) VMLaunchAccess(p Principal, ref string) VMAccess {
	if ok, _ := e.Evaluate(p, http.MethodPost, "/v1/vms/"+ref+"/start"); !ok {
		return VMAccess{}
	}
	return e.VMActionAccess(p, capVMLaunch)
}

// VMSecretAccess returns the VMs whose environment and logs p may read.
func (e *PolicyEngine) VMSecretAccess(p Principal) VMAccess {
	return e.VMGrantedAccess(p, capVMLaunch, capVMExec)
}

// VMLogAccess returns the VMs whose logs p may read: those it may launch or run
// commands in, and those a vm:logs rule covers. vm:logs grants nothing else,
// not even the VM's environment.
func (e *PolicyEngine) VMLogAccess(p Principal) VMAccess {
	return e.VMGrantedAccess(p, capVMLaunch, capVMExec, CapVMLogs)
}

// CheckNewVM reports whether p may create a VM with this owner and these tags:
// it must lie within p's vm:launch scope, and may carry a protected tag only if
// that scope names the tag.
func (e *PolicyEngine) CheckNewVM(p Principal, owner string, tags []string) error {
	if !e.VMActionAccess(p, capVMLaunch).Allows(owner, tags) {
		return errors.New("the new VM would be outside your vm_scope")
	}
	launch := e.VMGrantedAccess(p, capVMLaunch)
	for _, tag := range tags {
		if e.protectsTag(tag) && !launch.All() && !launch.NamesTag(tag) {
			return fmt.Errorf("tag %q is protected by a vm_scope", tag)
		}
	}
	return nil
}

// CheckTagChange reports whether p may replace a VM's tags. Adding or removing
// a protected tag needs vm:launch from a rule without a vm_scope.
func (e *PolicyEngine) CheckTagChange(p Principal, before, after []string) error {
	if e.MayChangeAnyTag(p) {
		return nil
	}
	changed := func(from, to []string) error {
		for _, tag := range from {
			if e.protectsTag(tag) && !slices.Contains(to, tag) {
				return fmt.Errorf("tag %q is protected by a vm_scope", tag)
			}
		}
		return nil
	}
	return errors.Join(changed(before, after), changed(after, before))
}

// MayChangeAnyTag reports whether no protected tag limits p.
func (e *PolicyEngine) MayChangeAnyTag(p Principal) bool {
	return e == nil || len(e.protectedTags) == 0 || e.VMGrantedAccess(p, capVMLaunch).All()
}

func (e *PolicyEngine) protectsTag(tag string) bool {
	return e != nil && e.protectedTags[tag]
}
