// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	scheddomain "github.com/Work-Fort/Nexus/scheduler/internal/domain"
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

func TestServiceAPIKeys_RegisterValidateRevoke(t *testing.T) {
	e := newEnv(t)
	e.build()
	ctx := context.Background()

	if _, err := e.svc.RegisterAPIKey(ctx, "agent-build", "not-hex", time.Hour); err == nil {
		t.Fatal("expected error on invalid sha256 fingerprint")
	}

	rawTok, hashHex, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := e.svc.RegisterAPIKey(ctx, "agent-build", "SHA256:"+strings.ToUpper(hashHex), time.Hour)
	if err != nil {
		t.Fatalf("RegisterAPIKey: %v", err)
	}
	if reg.Identity != "agent-build" || reg.ID != "key-"+hashHex[:12] {
		t.Fatalf("unexpected registered metadata: %+v", reg)
	}
	if _, err := e.svc.RegisterAPIKey(ctx, "agent-build", hashHex, time.Hour); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate RegisterAPIKey = %v, want ErrAlreadyExists", err)
	}

	p, err := e.svc.ValidateAPIKey(ctx, rawTok)
	if err != nil || p.Subject != "agent-build" {
		t.Fatalf("ValidateAPIKey after register = (%+v, %v)", p, err)
	}

	if err := e.svc.RevokeAPIKey(ctx, reg.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if _, err := e.svc.ValidateAPIKey(ctx, rawTok); !errors.Is(err, auth.ErrInvalidAPIKey) {
		t.Fatalf("ValidateAPIKey after revoke = %v, want ErrInvalidAPIKey", err)
	}
}

func TestServiceAPIKeys_RevokeUnknownIsNotFound(t *testing.T) {
	e := newEnv(t)
	e.build()
	if err := e.svc.RevokeAPIKey(context.Background(), "key-doesnotexist"); !errors.Is(err, scheddomain.ErrNotFound) {
		t.Fatalf("RevokeAPIKey unknown = %v, want ErrNotFound", err)
	}
}
