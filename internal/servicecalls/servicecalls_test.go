// SPDX-License-Identifier: Apache-2.0

package servicecalls

import (
	"sort"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	// Register the message types the lists name.
	_ "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	_ "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	_ "github.com/Work-Fort/Proto/gen/go/workfort/policy/v1"
)

var routeDirs = []string{"../infra/httpapi", "../../scheduler/internal/infra/httpapi"}

// TestServiceRoutesHaveTypes is the CI check (mise run check): every route
// the HTTP adapters register is either typed, a known gap with its item, or
// listed as used only by UIs and CLIs, and no list names a route that is
// gone.
func TestServiceRoutesHaveTypes(t *testing.T) {
	routes, err := ScanRoutes(routeDirs...)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) < 100 {
		t.Fatalf("found only %d routes: the scan is broken", len(routes))
	}
	registered := map[string]bool{}
	for _, r := range routes {
		registered[r] = true
		n := 0
		if _, ok := Typed[r]; ok {
			n++
		}
		if _, ok := Gaps[r]; ok {
			n++
		}
		if _, ok := ClientOnly[r]; ok {
			n++
		}
		switch n {
		case 0:
			t.Errorf("route %q has no Proto type: when another service calls it, add its types to Typed "+
				"(or, until Proto has them, to Gaps with the Proto item); when only UIs and CLIs call it, add it to ClientOnly", r)
		case 1:
		default:
			t.Errorf("route %q is in more than one list", r)
		}
	}
	for _, list := range []map[string]bool{keys(Typed), keys(Gaps), keys(ClientOnly)} {
		for r := range list {
			if !registered[r] {
				t.Errorf("%q is listed but not registered: remove it", r)
			}
		}
	}
}

func keys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// TestTypedRoutesNameRealMessages checks every name resolves to a message of
// the pinned Proto module.
func TestTypedRoutesNameRealMessages(t *testing.T) {
	names := make([]string, 0, len(Typed))
	for k := range Typed {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		r := Typed[k]
		if len(r.Callers) == 0 {
			t.Errorf("%s: no callers", k)
		}
		for _, name := range []string{r.Request, r.Response} {
			if name == "" {
				continue
			}
			if _, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(name)); err != nil {
				t.Errorf("%s: %s: %v", k, name, err)
			}
		}
		if (r.Response == "") != (r.Writer == WriterNone) {
			t.Errorf("%s: a response type needs a writer, and only a response type", k)
		}
	}
}

func TestLookup(t *testing.T) {
	r, ok := Lookup("post", "/v1/vms")
	if !ok || r.Request != "workfort.nexus.v1.CreateVmRequest" {
		t.Fatalf("Lookup(post, /v1/vms) = %+v, %v", r, ok)
	}
	if _, ok := Lookup("GET", "/v1/nope"); ok {
		t.Fatal("Lookup of an unknown route succeeded")
	}
}

// TestScanReadsDynamicRegistrations covers the registration styles the scan
// resolves: constants, concatenation, loops over literals and function
// literals called with literals.
func TestScanReadsDynamicRegistrations(t *testing.T) {
	routes, err := ScanRoutes(routeDirs...)
	if err != nil {
		t.Fatal(err)
	}
	have := keys(map[string]bool{})
	for _, r := range routes {
		have[r] = true
	}
	for _, want := range []string{
		"GET /v1/commands/cluster",     // "GET "+CommandsPath+"/cluster"
		"POST /v1/queue/pause",         // loop over a struct literal
		"POST /v1/vms/{id}/pause",      // function literal parameter
		"/v1/drive-snapshot-schedules", // loop over a string literal list
	} {
		if !have[want] {
			t.Errorf("scan missed %q", want)
		}
	}
}
