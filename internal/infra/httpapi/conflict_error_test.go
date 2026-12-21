// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// A ConflictError, also wrapped, becomes a 409 problem carrying check and vm_id.
func TestConflictErrorBody(t *testing.T) {
	for _, tc := range []struct{ check, vmID string }{
		{domain.CheckNameExists, "vm-existing"},
		{domain.CheckFenced, "vm-1"},
	} {
		err := fmt.Errorf("create: %w", &domain.ConflictError{Check: tc.check, VMID: tc.vmID, Detail: "x"})
		mapped := mapDomainError(err)
		se, ok := mapped.(huma.StatusError)
		if !ok || se.GetStatus() != http.StatusConflict {
			t.Fatalf("%s: mapped = %#v", tc.check, mapped)
		}
		b, jerr := json.Marshal(mapped)
		if jerr != nil {
			t.Fatal(jerr)
		}
		var body struct {
			Status int    `json:"status"`
			Check  string `json:"check"`
			VMID   string `json:"vm_id"`
		}
		if jerr := json.Unmarshal(b, &body); jerr != nil {
			t.Fatal(jerr)
		}
		if body.Status != http.StatusConflict || body.Check != tc.check || body.VMID != tc.vmID {
			t.Fatalf("%s: body = %s", tc.check, b)
		}
	}
}
