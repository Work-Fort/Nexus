// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/Work-Fort/Nexus/internal/app"
)

// protoField returns message's field name, failing unless it has tag number.
func protoField(t *testing.T, message, name string, number protoreflect.FieldNumber) {
	t.Helper()
	mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(message))
	if err != nil {
		t.Fatalf("%s: %v", message, err)
	}
	f := mt.Descriptor().Fields().ByName(protoreflect.Name(name))
	if f == nil {
		t.Fatalf("%s.%s: not in the pinned Proto", message, name)
	}
	if f.Number() != number {
		t.Errorf("%s.%s: tag %d, want %d", message, name, f.Number(), number)
	}
}

// jsonKeys are the JSON keys of struct type v.
func jsonKeys(v any) map[string]bool {
	keys := map[string]bool{}
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		keys[name] = true
	}
	return keys
}

// The hardware claims fields Proto added (Slice 4) are in the pinned Proto
// at their tags, and Nexus reads or writes each under the same key.
func TestHardwareClaimsProtoParity(t *testing.T) {
	api := registerRoutes(http.NewServeMux(), &app.VMService{}, app.NewHealthService())
	doc := api.OpenAPI()
	requests := []struct {
		message, field string
		number         protoreflect.FieldNumber
		method, path   string
	}{
		{"workfort.nexus.v1.CreateVmRequest", "device_classes", 39, "POST", "/v1/vms"},
		{"workfort.nexus.v1.CreateHostDeviceRequest", "shared", 6, "POST", "/v1/devices"},
	}
	for _, r := range requests {
		protoField(t, r.message, r.field, r.number)
		item := doc.Paths[r.path]
		if item == nil {
			t.Fatalf("%s %s: not a huma operation", r.method, r.path)
		}
		op := map[string]*huma.Operation{"POST": item.Post}[r.method]
		if op == nil || requestSchema(op) == nil {
			t.Fatalf("%s %s: no request body schema", r.method, r.path)
		}
		if resolveSchema(requestSchema(op), doc.Components.Schemas).Properties[r.field] == nil {
			t.Errorf("%s %s: handler does not read %s", r.method, r.path, r.field)
		}
	}
	responses := []struct {
		message, field string
		number         protoreflect.FieldNumber
		body           any
	}{
		{"workfort.nexus.v1.Vm", "hardware", 62, vmResponse{}},
		{"workfort.nexus.v1.HostDevice", "class", 9, deviceResponse{}},
		{"workfort.nexus.v1.HostDevice", "shared", 10, deviceResponse{}},
	}
	for _, r := range responses {
		protoField(t, r.message, r.field, r.number)
		if !jsonKeys(r.body)[r.field] {
			t.Errorf("%T: no %s key for %s", r.body, r.field, r.message)
		}
	}
	// NodeStatus is written by the scheduler; its key is checked there
	// (scheduler/internal/service), the Proto tag here.
	protoField(t, "workfort.nexus.v1.NodeStatus", "supports_vm_device_classes", 14)
}
