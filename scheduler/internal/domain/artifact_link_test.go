// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestArtifactLinkSignVerify(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	now := time.Unix(1_800_000_000, 0)
	c := ArtifactLinkClaims{Origin: "https://a.example", JobID: "j1", Attempt: 1, Name: "bin/x", SHA256: strings.Repeat("a", 64), Bytes: 3, Expires: now.Add(time.Minute).Unix()}
	tok, err := SignArtifactLink(key, c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tok, "/") || strings.Contains(tok, "+") {
		t.Errorf("token is not URL-safe: %s", tok)
	}
	got, err := VerifyArtifactLink(key, c.Origin, tok, now)
	if err != nil || got != c {
		t.Fatalf("verify: %+v %v", got, err)
	}
	if _, err := VerifyArtifactLink(key, c.Origin, tok, now.Add(time.Minute)); !errors.Is(err, ErrArtifactLinkExpired) {
		t.Errorf("at expiry: %v", err)
	}
	if _, err := VerifyArtifactLink(key, "https://b.example", tok, now); !errors.Is(err, ErrArtifactLinkInvalid) {
		t.Errorf("other origin: %v", err)
	}
	if _, err := VerifyArtifactLink([]byte(strings.Repeat("z", 32)), c.Origin, tok, now); !errors.Is(err, ErrArtifactLinkInvalid) {
		t.Errorf("other key: %v", err)
	}
	if _, err := SignArtifactLink([]byte("short"), c); err == nil {
		t.Error("a short key signs")
	}
	if _, err := VerifyArtifactLink([]byte("short"), c.Origin, tok, now); !errors.Is(err, ErrArtifactLinkInvalid) {
		t.Errorf("short key verifies: %v", err)
	}
}
