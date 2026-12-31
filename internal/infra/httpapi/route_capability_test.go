// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/vmguard"
)

// read marks a route open to any principal that matches a nexus policy rule.
const read = "read"

// routeCapabilities lists every VM API route with the capabilities that grant
// it, any one of which is enough.
var routeCapabilities = map[string][]string{
	"GET /v1/vms":                                {read},
	"POST /v1/vms":                               {"vm:launch"},
	"GET /v1/vms/events":                         {read},
	"POST /v1/vms/import":                        {"vm:launch"},
	"GET /v1/vms/{id}":                           {read},
	"PATCH /v1/vms/{id}":                         {"vm:launch"},
	"DELETE /v1/vms/{id}":                        {"vm:delete"},
	"GET /v1/vms/{id}/console":                   {"vm:exec"},
	"GET /v1/vms/{id}/endpoints/{name}/metrics":  {"node:admin", "vm:metrics"},
	"GET /v1/sd/prometheus":                      {"node:admin", "vm:metrics"},
	"GET /v1/commands/completions/vms":           {read},
	"PUT /v1/vms/{id}/env":                       {"vm:launch"},
	"PATCH /v1/vms/{id}/env":                     {"vm:launch"},
	"PUT /v1/vms/{id}/shares":                    {"vm:launch"},
	"PATCH /v1/vms/{id}/shares":                  {"vm:launch"},
	"GET /v1/host-shares":                        {read},
	"POST /v1/vms/{id}/exec":                     {"vm:exec"},
	"POST /v1/vms/{id}/exec/stream":              {"vm:exec"},
	"GET /v1/vms/{id}/exec/stream":               {"vm:exec"},
	"POST /v1/vms/{id}/exec-tokens":              {"vm:launch"}, // also needs vm:exec
	"DELETE /v1/vms/{id}/exec-tokens":            {"vm:launch"},
	"DELETE /v1/vms/{id}/exec-tokens/{token_id}": {"vm:launch"},
	"POST /v1/vms/{id}/export":                   {"vm:launch"},
	"POST /v1/vms/{id}/heartbeat":                {"vm:exec", "vm:launch"},
	"PUT /v1/vms/{id}/image":                     {"vm:launch"},
	"PUT /v1/vms/{id}/resources":                 {"vm:launch"},
	"GET /v1/vms/{id}/logs":                      {read},
	"POST /v1/vms/{id}/migrate":                  {"vm:launch"},
	"PUT /v1/vms/{id}/health-check":              {"vm:launch"}, // a command also needs vm:exec
	"PUT /v1/vms/{id}/restart-policy":            {"vm:launch"},
	"GET /v1/vms/{id}/snapshots":                 {read},
	"POST /v1/vms/{id}/snapshots":                {"vm:launch"},
	"DELETE /v1/vms/{id}/snapshots/{snap}":       {"vm:delete"},
	"POST /v1/vms/{id}/snapshots/{snap}/clone":   {"vm:launch"},
	"POST /v1/vms/{id}/snapshots/{snap}/restore": {"vm:launch"},
	"POST /v1/vms/{id}/start":                    {"vm:launch"},
	"POST /v1/vms/{id}/stop":                     {"vm:launch"},
	"POST /v1/vms/{id}/pause":                    {"vm:launch"},
	"POST /v1/vms/{id}/resume":                   {"vm:launch"},
	"POST /v1/vms/{id}/hold":                     {"vm:launch"},
	"DELETE /v1/vms/{id}/hold":                   {"vm:launch"},
	"POST /v1/vms/{id}/interrupt":                {"vm:launch"},
	// Runs one fixed command in the VM to read root's shell, never the caller's.
	"POST /v1/vms/{id}/sync-shell": {"vm:launch"},
	"PUT /v1/vms/{id}/tags":        {"vm:launch"},
	"PUT /v1/vms/{id}/owner":       {"node:admin"},

	"GET /v1/vms/{id}/endpoints/{name}/proxy":               {"node:admin", "vm:preview"},
	"GET /v1/vms/{id}/endpoints/{name}/proxy/{path...}":     {"node:admin", "vm:preview"},
	"POST /v1/vms/{id}/endpoints/{name}/proxy":              {"node:admin", "vm:preview"},
	"POST /v1/vms/{id}/endpoints/{name}/proxy/{path...}":    {"node:admin", "vm:preview"},
	"PUT /v1/vms/{id}/endpoints/{name}/proxy":               {"node:admin", "vm:preview"},
	"PUT /v1/vms/{id}/endpoints/{name}/proxy/{path...}":     {"node:admin", "vm:preview"},
	"PATCH /v1/vms/{id}/endpoints/{name}/proxy":             {"node:admin", "vm:preview"},
	"PATCH /v1/vms/{id}/endpoints/{name}/proxy/{path...}":   {"node:admin", "vm:preview"},
	"DELETE /v1/vms/{id}/endpoints/{name}/proxy":            {"node:admin", "vm:preview"},
	"DELETE /v1/vms/{id}/endpoints/{name}/proxy/{path...}":  {"node:admin", "vm:preview"},
	"OPTIONS /v1/vms/{id}/endpoints/{name}/proxy":           {"node:admin", "vm:preview"},
	"OPTIONS /v1/vms/{id}/endpoints/{name}/proxy/{path...}": {"node:admin", "vm:preview"},

	"GET /v1/drives":        {read},
	"POST /v1/drives":       {"drive:create"},
	"POST /v1/keyed/drives": {"drive:create"},
	"POST /v1/keyed/vms":    {"vm:launch"},
	"POST /v1/keyed/drives/{drive_id}/conditional-delete": {"drive:create"},
	"POST /v1/keyed/vms/{vm_id}/conditional-delete":       {"vm:delete"},
	"POST /v1/drives/clone":                               {"drive:create"},
	"GET /v1/drives/{id}":                                 {read},
	"POST /v1/drives/{drive_id}/credential":               {"drive:create"},
	"GET /v1/drives/{drive_id}/credential":                {read},
	"POST /v1/drives/{drive_id}/credential/retire":        {"drive:create"},
	"POST /v1/drives/{drive_id}/credential/protect":       {"drive:create"},
	"DELETE /v1/drives/{id}":                              {"drive:create"},
	"PUT /v1/drives/{id}/pin-hot":                         {"drive:create"},
	"POST /v1/drives/{id}/resize":                         {"drive:create"},
	"PUT /v1/drives/{id}/owner":                           {"drive:create"},
	"POST /v1/drives/{id}/stage-hot":                      {"drive:create"},
	"POST /v1/drives/{id}/attach":                         {"drive:create"},
	"POST /v1/drives/{id}/detach":                         {"drive:create"},
	"PUT /v1/drives/{id}/snapshot-space":                  {"drive:snapshot-admin", "node:admin"},

	"GET /v1/drive-snapshots":                {read},
	"POST /v1/drive-snapshots":               {"drive:create"},
	"GET /v1/drive-snapshots/{id}":           {read},
	"POST /v1/drive-snapshots/{id}/restore":  {"drive:create"},
	"POST /v1/drive-snapshots/{id}/rollback": {"drive:create"},
	"PATCH /v1/drive-snapshots/{id}":         {"drive:snapshot-admin", "node:admin"},
	"DELETE /v1/drive-snapshots/{id}":        {"drive:snapshot-admin", "node:admin"},

	"GET /v1/drive-snapshot-schedules":         {read},
	"POST /v1/drive-snapshot-schedules":        {"drive:snapshot-admin", "node:admin"},
	"GET /v1/drive-snapshot-schedules/{id}":    {read},
	"PATCH /v1/drive-snapshot-schedules/{id}":  {"drive:snapshot-admin", "node:admin"},
	"DELETE /v1/drive-snapshot-schedules/{id}": {"drive:snapshot-admin", "node:admin"},

	"GET /v1/devices":              {read},
	"POST /v1/devices":             {"node:admin"},
	"GET /v1/devices/{id}":         {read},
	"DELETE /v1/devices/{id}":      {"device:attach"},
	"POST /v1/devices/{id}/attach": {"device:attach"},
	"POST /v1/devices/{id}/detach": {"device:attach"},

	"GET /v1/templates":          {read},
	"POST /v1/templates":         {"node:admin", "vm:launch"},
	"GET /v1/templates/{ref}":    {read},
	"PUT /v1/templates/{ref}":    {"node:admin", "vm:launch"},
	"DELETE /v1/templates/{ref}": {"node:admin", "vm:launch"},

	"GET /v1/networks":             {read},
	"POST /v1/networks":            {"node:admin", "vm:launch"},
	"GET /v1/networks/{id}":        {read},
	"PUT /v1/networks/{id}/policy": {"node:admin", "vm:launch"},
	"DELETE /v1/networks/{id}":     {"node:admin", "vm:launch"},
	"POST /v1/network/reset":       {"node:admin"},
	"GET /v1/vpn/status":           {read},

	"GET /health":                {read},
	"GET /v1/prometheus/targets": {read},
	"POST /v1/node/reconcile":    {"node:admin"},
	"GET /v1/node/publish":       {read},
	"PUT /v1/node/publish":       {"node:admin"},
	"GET /docs":                  {read},
	"GET /openapi.json":          {read},
	"GET /openapi.yaml":          {read},
	"GET /openapi-3.0.json":      {read},
	"GET /openapi-3.0.yaml":      {read},
	"GET /schemas/{schema}":      {read},
}

// routeRecorder is a mux that also remembers the patterns registered on it.
type routeRecorder struct {
	*http.ServeMux
	patterns []string
}

func (r *routeRecorder) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	r.patterns = append(r.patterns, pattern)
	r.ServeMux.HandleFunc(pattern, h)
}

// grantingCapabilities returns the capabilities that each allow the request on
// their own, or read when a rule with an unrelated capability is enough.
func grantingCapabilities(t *testing.T, method, path string) []string {
	t.Helper()
	const unrelated = "unrelated"
	var granting []string
	for _, c := range []string{
		unrelated, "admin:keys", "build:submit", "device:attach", "drive:create",
		"drive:snapshot-admin", "key:admin", "node:admin", "vm:delete", "vm:exec", "vm:launch", "vm:metrics", "vm:preview",
	} {
		doc, err := json.Marshal(auth.PolicyDocument{Nexus: []auth.NexusPolicyRule{
			{Principals: []string{"caller"}, Capabilities: []string{c}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		pe, err := auth.ParsePolicy(doc)
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := pe.Evaluate(auth.Principal{Subject: "caller", AuthMethod: "apikey"}, method, path); ok {
			if c == unrelated {
				return []string{read}
			}
			granting = append(granting, c)
		}
	}
	return granting
}

// Every registered route must be listed in routeCapabilities, so a new or
// renamed route cannot silently fall through to another capability.
func TestRouteCapabilities(t *testing.T) {
	t.Parallel()
	rec := &routeRecorder{ServeMux: http.NewServeMux()}
	registerRoutes(rec, &app.VMService{}, app.NewHealthService())

	for _, pattern := range rec.patterns {
		want, ok := routeCapabilities[pattern]
		if !ok {
			t.Errorf("route %q has no expected capability: check capabilitiesForHTTP in internal/infra/auth, then list it in routeCapabilities", pattern)
			continue
		}
		method, tmpl, _ := strings.Cut(pattern, " ")
		// Names are the caller's choice, so none may change what is required:
		// not one matching an action, nor one holding an escaped slash.
		for _, name := range []string{"ref-1", "a/b", "exec", "stream", "console", "heartbeat"} {
			path := fillPath(tmpl, name)
			if strings.Contains(tmpl, "/proxy") && strings.Contains(name, "/") {
				// Matched by position: only the path below the proxy holds slashes.
				path = strings.Replace(fillPath(tmpl, "ref-1"), "/proxy/ref-1", "/proxy/"+name, 1)
			}
			if got := grantingCapabilities(t, method, path); !slices.Equal(got, want) {
				t.Errorf("%s %s (route %q) is granted by %v, want %v", method, path, pattern, got, want)
			}
			if strings.Contains(name, "/") {
				continue // not a name that a VM can have
			}
			if got := scopedCapabilities(t, method, path); !slices.Equal(got, wantScoped(pattern, want)) {
				t.Errorf("%s %s (route %q) is limited by the vm_scope of %v when forwarded, want %v", method, path, pattern, got, wantScoped(pattern, want))
			}
		}
	}
	for pattern := range routeCapabilities {
		if !slices.Contains(rec.patterns, pattern) {
			t.Errorf("routeCapabilities lists %q, which is not registered", pattern)
		}
	}
}

// wantScoped returns the capabilities whose vm_scope limits a route.
func wantScoped(pattern string, caps []string) []string {
	if pattern == "GET /v1/vms/{id}/logs" {
		return []string{"vm:exec", "vm:launch"} // open to any rule, but only for VMs of these
	}
	if pattern == "GET /v1/sd/prometheus" || pattern == "GET /v1/commands/completions/vms" {
		return nil // not a VM route, so no vm_scope applies
	}
	var out []string
	for _, c := range caps {
		if c != read && c != "node:admin" { // neither can have a scope
			out = append(out, c)
		}
	}
	return out
}

// scopedCapabilities returns the capabilities with which a rule that has a
// vm_scope allows the request for VMs in that scope, and only for those, when
// the request is forwarded to another host.
func scopedCapabilities(t *testing.T, method, path string) []string {
	t.Helper()
	var out []string
	for _, c := range []string{"build:submit", "device:attach", "drive:create", "drive:snapshot-admin", "vm:delete", "vm:exec", "vm:launch", "vm:metrics", "vm:preview"} {
		pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["caller"], "capabilities": ["` + c + `"], "vm_scope": {"tags": ["in"]}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		access, ok := vmguard.ParseRoute(method, path).Access(pe, auth.Principal{Subject: "caller", AuthMethod: "apikey"})
		if ok && access.Allows("", []string{"in"}) {
			if access.All() || access.Allows("", []string{"out"}) {
				t.Errorf("%s %s: the vm_scope of %s is ignored", method, path, c)
			}
			out = append(out, c)
		}
	}
	return out
}

func fillPath(tmpl, name string) string {
	segs := strings.Split(tmpl, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") {
			segs[i] = name
		}
	}
	return strings.Join(segs, "/")
}

// MCP tools share one endpoint, so the policy cannot tell them apart by path:
// calling any of them, vm_exec included, takes node:admin.
func TestMCPEndpointCapability(t *testing.T) {
	t.Parallel()
	if got := grantingCapabilities(t, http.MethodPost, "/mcp"); !slices.Equal(got, []string{"node:admin"}) {
		t.Errorf("POST /mcp is granted by %v, want node:admin", got)
	}
}
