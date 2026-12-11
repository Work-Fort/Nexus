// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func TestServiceAPIKeys_CreateValidateListRevoke(t *testing.T) {
	e := newEnv(t)
	e.build()
	ctx := context.Background()

	issued, err := e.svc.CreateAPIKey(ctx, "agent-scope-antigravity", time.Hour)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if !strings.HasPrefix(issued.Token, auth.KeyPrefix) {
		t.Fatalf("token %q missing nxk_ prefix", issued.Token)
	}

	p, err := e.svc.ValidateAPIKey(ctx, issued.Token)
	if err != nil {
		t.Fatalf("ValidateAPIKey: %v", err)
	}
	if p.Subject != "agent-scope-antigravity" || p.AuthMethod != "apikey" {
		t.Fatalf("principal = %+v", p)
	}

	keys, err := e.svc.ListAPIKeys(ctx)
	if err != nil || len(keys) != 1 || keys[0].ID != issued.ID {
		t.Fatalf("ListAPIKeys = (%+v, %v)", keys, err)
	}

	if err := e.svc.RevokeAPIKey(ctx, issued.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if _, err := e.svc.ValidateAPIKey(ctx, issued.Token); !errors.Is(err, auth.ErrInvalidAPIKey) {
		t.Fatalf("ValidateAPIKey after revoke = %v, want ErrInvalidAPIKey", err)
	}
}
