package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func loadShareConfig(t *testing.T, doc string) {
	t.Helper()
	config.Reset()
	t.Cleanup(config.Reset)
	config.Init()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
}

func TestLoadHostSharesCarriesRestricted(t *testing.T) {
	dir := t.TempDir()
	loadShareConfig(t, `
host_shares:
  - name: open
    host_path: `+dir+`
    container_path: /run/open
  - name: closed
    host_path: `+dir+`
    container_path: /run/closed
    restricted: true
`)
	shares, err := loadHostShares()
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 2 || shares[0].Restricted || !shares[1].Restricted {
		t.Fatalf("shares = %+v", shares)
	}
}

func TestLoadHostSharesRefusesRestrictedAutoAttach(t *testing.T) {
	loadShareConfig(t, `
host_shares:
  - name: closed
    host_path: /srv/closed
    container_path: /run/closed
    restricted: true
    auto_attach: true
`)
	_, err := loadHostShares()
	if err == nil || !strings.Contains(err.Error(), "restricted and auto_attach") {
		t.Fatalf("loadHostShares = %v, want restricted/auto_attach refusal", err)
	}
}

func TestUnenforcedRestrictedShares(t *testing.T) {
	shares := []domain.HostShare{
		{Name: "open"},
		{Name: "closed", Restricted: true},
		{Name: "secret", Restricted: true},
	}
	want := []string{"closed", "secret"}
	if got := unenforcedRestrictedShares(shares, nil); !slices.Equal(got, want) {
		t.Errorf("no policy: %v, want %v", got, want)
	}

	aclsOnly, err := auth.ParsePolicy([]byte(`{"acls":[{"action":"allow","src":["*"],"methods":["*"],"paths":["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := unenforcedRestrictedShares(shares, aclsOnly); !slices.Equal(got, want) {
		t.Errorf("policy without nexus rules: %v, want %v", got, want)
	}

	withRules, err := auth.ParsePolicy([]byte(`{"nexus":[{"principals":["alice"],"capabilities":["vm:launch"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := unenforcedRestrictedShares(shares, withRules); got != nil {
		t.Errorf("policy with nexus rules: %v, want none", got)
	}
	if got := unenforcedRestrictedShares(shares[:1], nil); got != nil {
		t.Errorf("no restricted shares: %v, want none", got)
	}
}
