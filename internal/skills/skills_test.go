// SPDX-License-Identifier: Apache-2.0
package skills

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	var names []string
	for _, s := range List() {
		names = append(names, s.Name)
		if s.Description == "" {
			t.Errorf("%s: empty description", s.Name)
		}
		parsed, err := parse(s.Content)
		if err != nil || parsed != s {
			t.Errorf("%s: content does not parse back: %v", s.Name, err)
		}
		if _, err := files.ReadFile("docs/" + s.Name + ".md"); err != nil {
			t.Errorf("%s: file name differs from the skill's name", s.Name)
		}
	}
	if want := []string{"nexus-cli", "nexus-cluster", "nexus-jobs", "nexus-vms"}; !slices.Equal(names, want) {
		t.Errorf("names = %v, want %v", names, want)
	}
}

func TestListReturnsACopy(t *testing.T) {
	List()[0].Name = "changed"
	if got := List()[0].Name; got == "changed" {
		t.Error("changing List's result changed the embedded skills")
	}
}

func TestGet(t *testing.T) {
	if s, ok := Get("nexus-cli"); !ok || s.Name != "nexus-cli" {
		t.Errorf("Get(nexus-cli) = %q, %t", s.Name, ok)
	}
	if _, ok := Get("nope"); ok {
		t.Error("Get(nope) found a skill")
	}
}

func TestParseRefusesMalformedDocuments(t *testing.T) {
	for name, doc := range map[string]string{
		"no frontmatter":        "# Title\n",
		"unclosed frontmatter":  "---\nname: a\ndescription: b\n",
		"invalid yaml":          "---\nname: [\n---\nbody\n",
		"no name":               "---\ndescription: b\n---\nbody\n",
		"no description":        "---\nname: a\n---\nbody\n",
		"multiline description": "---\nname: a\ndescription: |\n  b\n  c\n---\nbody\n",
		"no body":               "---\nname: a\ndescription: b\n---\n\n",
	} {
		if _, err := parse(doc); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// The guides ship in a generic product: hosts must be reserved example names,
// and addresses loopback, documentation or virtual network examples.
func TestNoDeploymentDetails(t *testing.T) {
	urlHost := regexp.MustCompile(`https?://([A-Za-z0-9.-]+)`)
	ipv4 := regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	secret := regexp.MustCompile(`(nxk|sfk|whsec)_[A-Za-z0-9+/]{8,}|BEGIN [A-Z ]*PRIVATE KEY`)
	docRange := netip.MustParsePrefix("192.0.2.0/24")
	vpcRange := netip.MustParsePrefix("10.0.0.0/8") // CIDR examples for virtual networks
	for _, s := range List() {
		for _, m := range urlHost.FindAllStringSubmatch(s.Content, -1) {
			h := m[1]
			if h != "127.0.0.1" && h != "localhost" && h != "example.com" && !strings.HasSuffix(h, ".example.com") {
				t.Errorf("%s: URL host %q is not an example name", s.Name, h)
			}
		}
		for _, m := range ipv4.FindAllString(s.Content, -1) {
			a, err := netip.ParseAddr(m)
			if err != nil || (!a.IsLoopback() && !docRange.Contains(a) && !vpcRange.Contains(a)) {
				t.Errorf("%s: address %q is not an example", s.Name, m)
			}
		}
		if m := secret.FindString(s.Content); m != "" {
			t.Errorf("%s: looks like a secret: %q", s.Name, m)
		}
	}
}
