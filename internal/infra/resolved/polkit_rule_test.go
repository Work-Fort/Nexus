// SPDX-License-Identifier: Apache-2.0
package resolved

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/dnslink"
)

const polkitRuleFile = "../../../dist/49-nexus-resolved.rules"

// polkitHarness runs the rule file named by its first argument with a stubbed
// polkit object, and prints the result for each case of the second argument.
const polkitHarness = `
const [file, cases] = process.argv.slice(1);
const rules = [];
const polkit = {Result: {YES: "yes"}, addRule: (f) => rules.push(f)};
new Function("polkit", require("fs").readFileSync(file, "utf8"))(polkit);
if (rules.length !== 1) throw new Error("want 1 rule, got " + rules.length);
console.log(JSON.stringify(JSON.parse(cases).map((c) => rules[0](
  {id: c.action, lookup: (key) => key === "interface" ? c.interface ?? undefined : undefined},
  {local: c.local, active: c.active, isInGroup: (g) => c.groups.includes(g)},
) ?? "")));
`

type polkitCase struct {
	Action string `json:"action"`
	// Interface is nil if systemd passes none, as before version 256.
	Interface *string  `json:"interface"`
	Groups    []string `json:"groups"`
	Local     bool     `json:"local"`
	Active    bool     `json:"active"`
	want      string
	name      string
}

func TestPolkitRule(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not installed, and CI must run this test")
		}
		t.Skip("node is not installed")
	}

	const prefix = "org.freedesktop.resolve1."
	subjects := []struct {
		name          string
		groups        []string
		local, active bool
		onDNSLink     bool // allowed on the link for host DNS
		onOther       bool // allowed on another link, or if none is passed
	}{
		{"group member without a session", []string{"users", "nexus"}, false, false, true, false},
		{"local active user", []string{"users"}, true, true, true, true},
		{"local active group member", []string{"users", "nexus"}, true, true, true, true},
		{"neither", []string{"users"}, false, false, false, false},
		{"local inactive user", []string{"users"}, true, false, false, false},
		{"remote active user", []string{"users"}, false, true, false, false},
		{"member of a similar group", []string{"nexus-users"}, false, false, false, false},
	}
	// The name the daemon uses, so this also checks the name in the rule.
	dnsLink, similar, bridge, other := dnslink.Name, dnslink.Name+"1", "nexus0", "eth0"
	links := []struct {
		name      string
		iface     *string
		isDNSLink bool
	}{
		{"DNS link", &dnsLink, true},
		{"similar name", &similar, false},
		{"VM bridge", &bridge, false},
		{"eth0", &other, false},
		{"no interface", nil, false},
	}
	actions := []struct {
		id      string
		allowed bool
	}{
		{prefix + "set-dns-servers", true},
		{prefix + "set-domains", true},
		{prefix + "set-default-route", true},
		{prefix + "revert", true},
		{prefix + "set-dnssec", false},
		{prefix + "set-dnssec-negative-trust-anchors", false},
		{prefix + "revert-other", false}, // not a prefix match
		{"org.freedesktop.systemd1.manage-units", false},
	}

	var cases []polkitCase
	for _, s := range subjects {
		for _, a := range actions {
			for _, l := range links {
				c := polkitCase{
					Action: a.id, Interface: l.iface, Groups: s.groups, Local: s.local, Active: s.active,
					name: s.name + "/" + a.id + "/" + l.name,
				}
				if a.allowed && (s.onOther || s.onDNSLink && l.isDNSLink) {
					c.want = "yes"
				}
				cases = append(cases, c)
			}
		}
	}
	in, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(node, "-e", polkitHarness, polkitRuleFile, string(in))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("run the rule: %v", err)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("result %q: %v", out, err)
	}
	if len(got) != len(cases) {
		t.Fatalf("got %d results for %d cases", len(got), len(cases))
	}
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got[i], c.want)
		}
	}
}
