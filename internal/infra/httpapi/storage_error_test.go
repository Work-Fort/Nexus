// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// A storage failure is a 500 whose detail carries the cause, not a bare
// "internal server error".
func TestStorageFailedDetail(t *testing.T) {
	err := fmt.Errorf(`delete drive "d": %w: disk quota exceeded`, domain.ErrStorageFailed)
	mapped := mapDomainError(err)
	se, ok := mapped.(huma.StatusError)
	if !ok || se.GetStatus() != http.StatusInternalServerError {
		t.Fatalf("mapped = %#v", mapped)
	}
	if !strings.Contains(se.Error(), "disk quota exceeded") {
		t.Errorf("detail = %q, want the cause", se.Error())
	}
}
