// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/tailscale/hujson"
)

// ACLRule defines a single ordered access control rule in a HuJSON policy document.
type ACLRule struct {
	Action  string   `json:"action"` // "allow" or "deny"
	Src     []string `json:"src"`
	Methods []string `json:"methods"`
	Paths   []string `json:"paths"`
}

// PolicyDocument is the JSON/HuJSON authorization policy configuration.
type PolicyDocument struct {
	Groups map[string][]string `json:"groups,omitempty"`
	ACLs   []ACLRule           `json:"acls"`
}

// PolicyEngine evaluates Principals and HTTP requests against an ordered HuJSON ACL table.
type PolicyEngine struct {
	groups       map[string]map[string]bool
	memberGroups map[string][]string
	rules        []ACLRule
}

// ParsePolicy parses a HuJSON (comments + trailing commas) policy document into a PolicyEngine.
func ParsePolicy(raw []byte) (*PolicyEngine, error) {
	std, err := hujson.Standardize(raw)
	if err != nil {
		return nil, fmt.Errorf("parse hujson policy: %w", err)
	}
	var doc PolicyDocument
	if err := json.Unmarshal(std, &doc); err != nil {
		return nil, fmt.Errorf("decode policy document: %w", err)
	}
	if len(doc.ACLs) == 0 {
		return nil, fmt.Errorf("policy document must define at least one acl rule")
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

	return &PolicyEngine{
		groups:       groups,
		memberGroups: memberGroups,
		rules:        rules,
	}, nil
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
	if e == nil {
		return true, "no policy configured"
	}
	identities := e.expandIdentities(p)
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	cleanPath := reqPath
	if cleanPath == "" {
		cleanPath = "/"
	}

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
	return false, "default deny: no matching acl rule"
}

func (e *PolicyEngine) expandIdentities(p Principal) map[string]bool {
	ids := map[string]bool{}
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			ids[s] = true
		}
	}
	add(p.Subject)
	add(p.Email)
	if p.PeerID != "" {
		add(p.PeerID)
		add("peer:" + p.PeerID)
	}
	for _, g := range p.Groups {
		add(g)
	}

	// Expand policy groups matching any known identity (including one pass of nested groups).
	for gName, members := range e.groups {
		for id := range ids {
			if members[id] {
				add(gName)
				break
			}
		}
	}
	for id := range ids {
		for _, gName := range e.memberGroups[id] {
			add(gName)
		}
	}
	return ids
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
