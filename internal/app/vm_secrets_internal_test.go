// SPDX-License-Identifier: Apache-2.0
package app

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// A drop, which wipes the held files, must not zero the files a start got.
func TestHeldSecretsReturnsCopy(t *testing.T) {
	s := &VMService{secretSets: map[string]*secretSet{}}
	s.holdSecrets("vm1", []domain.SecretFile{{Name: "token", Content: domain.SecretContent("hunter2")}}, domain.SecretsKeep)
	got := s.heldSecrets("vm1")
	if len(got) != 1 || string(got[0].Content) != "hunter2" {
		t.Fatalf("held = %+v", got)
	}
	s.dropSecrets("vm1")
	if string(got[0].Content) != "hunter2" {
		t.Fatalf("content after a drop = %q, want it kept in the copy", got[0].Content.Bytes())
	}
	if s.heldSecrets("vm1") != nil || s.hasHeldSecrets("vm1") {
		t.Fatal("files still held after a drop")
	}
}
