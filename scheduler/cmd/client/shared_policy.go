// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/tailscale/hujson"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

const sharedPolicyPath = "/v1/policy/shared"

// sharedPolicySaveAttempts caps the read-edit-save cycles a group or rule edit makes when the
// policy keeps changing underneath it (409).
const sharedPolicySaveAttempts = 3

// errRuleMoved reports that a 409 retry found the rule an index named moved or changed.
var errRuleMoved = errors.New("policy rule moved or changed")

// sharedSnapshot is the part of a workfort.policy.v1 GetPolicyResponse the CLI reads.
type sharedSnapshot struct {
	Snapshot struct {
		Revision struct {
			Revision json.Number `json:"revision"`
		} `json:"revision"`
		Hujson string `json:"hujson"`
	} `json:"snapshot"`
}

// policyDoc is a policy document being edited: groups and nexus rules decoded, every other
// top-level key (acls, tests, ...) and every rule the edit does not touch kept as written.
type policyDoc struct {
	Groups map[string][]string
	Nexus  []auth.NexusPolicyRule
	rules  []json.RawMessage
	rest   map[string]json.RawMessage
}

func decodePolicyDoc(raw string) (*policyDoc, error) {
	d := &policyDoc{rest: map[string]json.RawMessage{}}
	if strings.TrimSpace(raw) == "" {
		return d, nil
	}
	std, err := hujson.Standardize([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("parse hujson policy: %w", err)
	}
	if err := json.Unmarshal(std, &d.rest); err != nil {
		return nil, fmt.Errorf("decode policy document: %w", err)
	}
	if g, ok := d.rest["groups"]; ok {
		if err := json.Unmarshal(g, &d.Groups); err != nil {
			return nil, fmt.Errorf("decode groups: %w", err)
		}
	}
	if n, ok := d.rest["nexus"]; ok {
		if err := json.Unmarshal(n, &d.rules); err != nil {
			return nil, fmt.Errorf("decode nexus rules: %w", err)
		}
		if err := json.Unmarshal(n, &d.Nexus); err != nil {
			return nil, fmt.Errorf("decode nexus rules: %w", err)
		}
	}
	return d, nil
}

// encode writes the document back; a rule equal to its decoded original keeps its raw form.
func (d *policyDoc) encode() ([]byte, error) {
	out := map[string]json.RawMessage{}
	for k, v := range d.rest {
		out[k] = v
	}
	delete(out, "groups")
	delete(out, "nexus")
	if len(d.Groups) > 0 {
		b, err := json.Marshal(d.Groups)
		if err != nil {
			return nil, err
		}
		out["groups"] = b
	}
	if len(d.Nexus) > 0 {
		// keep untouched rules byte-for-byte (unknown fields included)
		orig := map[string][]json.RawMessage{}
		for _, raw := range d.rules {
			var r auth.NexusPolicyRule
			if json.Unmarshal(raw, &r) == nil {
				k, _ := json.Marshal(r)
				orig[string(k)] = append(orig[string(k)], raw)
			}
		}
		rules := make([]json.RawMessage, 0, len(d.Nexus))
		for _, r := range d.Nexus {
			k, err := json.Marshal(r)
			if err != nil {
				return nil, err
			}
			if raws := orig[string(k)]; len(raws) > 0 {
				rules = append(rules, raws[0])
				orig[string(k)] = raws[1:]
				continue
			}
			rules = append(rules, k)
		}
		b, err := json.Marshal(rules)
		if err != nil {
			return nil, err
		}
		out["nexus"] = b
	}
	return json.MarshalIndent(out, "", "  ")
}

func fetchSharedPolicy(ctx context.Context, c *api.Client) (*policyDoc, int64, error) {
	b, err := c.Do(ctx, http.MethodGet, sharedPolicyPath, nil)
	if err != nil {
		return nil, 0, err
	}
	var s sharedSnapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, 0, fmt.Errorf("policy: the answer is not understood: %w", err)
	}
	rev := int64(0)
	if v := s.Snapshot.Revision.Revision.String(); v != "" {
		if rev, err = strconv.ParseInt(v, 10, 64); err != nil {
			return nil, 0, fmt.Errorf("policy: bad revision %q", v)
		}
	}
	doc, err := decodePolicyDoc(s.Snapshot.Hujson)
	return doc, rev, err
}

// editSharedPolicy reads the active policy, applies edit and saves the result with the
// revision it read as base_revision. On 409 it reads again and re-applies edit, up to
// sharedPolicySaveAttempts times. It returns the saved revision.
func editSharedPolicy(ctx context.Context, c *api.Client, note string, edit func(*policyDoc) error) (string, error) {
	var lastErr error
	for attempt := 0; attempt < sharedPolicySaveAttempts; attempt++ {
		doc, rev, err := fetchSharedPolicy(ctx, c)
		if err != nil {
			return "", err
		}
		if err := edit(doc); err != nil {
			return "", err
		}
		raw, err := doc.encode()
		if err != nil {
			return "", err
		}
		body, err := json.Marshal(map[string]any{
			"draft":         map[string]any{"hujson": string(raw) + "\n"},
			"base_revision": strconv.FormatInt(rev, 10),
			"note":          note,
		})
		if err != nil {
			return "", err
		}
		b, err := c.Do(ctx, http.MethodPut, sharedPolicyPath, body)
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
			lastErr = err
			continue
		}
		if err != nil {
			return "", err
		}
		var resp struct {
			Revision struct {
				Revision json.Number `json:"revision"`
			} `json:"revision"`
		}
		_ = json.Unmarshal(b, &resp)
		return resp.Revision.Revision.String(), nil
	}
	return "", fmt.Errorf("policy kept changing while saving (%d attempts): %w", sharedPolicySaveAttempts, lastErr)
}

func readSharedPolicy(cmd *cobra.Command, base func() string) (*policyDoc, int64, error) {
	return fetchSharedPolicy(cmd.Context(), api.New(base()))
}

func printSaved(w io.Writer, rev string) {
	_, _ = fmt.Fprintf(w, "saved revision %s\n", rev)
}

// SharedPolicyCommands returns the "group" and "rule" commands that edit the runtime policy
// through the shared workfort.policy.v1 API (read, edit, save with base_revision, retry on
// 409), for the nexus policy command.
func SharedPolicyCommands(base func() string) []*cobra.Command {
	return []*cobra.Command{policyGroupCmd(base), policyRuleCmd(base)}
}

func policyGroupCmd(base func() string) *cobra.Command {
	root := &cobra.Command{Use: "group", Short: "List and edit the policy's groups through the shared policy API"}
	var note string

	var listJSON bool
	list := &cobra.Command{Use: "list", Short: "List groups and their members", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, rev, err := readSharedPolicy(cmd, base)
			if err != nil {
				return err
			}
			if listJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"revision": rev, "groups": doc.Groups})
			}
			names := make([]string, 0, len(doc.Groups))
			for n := range doc.Groups {
				names = append(names, n)
			}
			sort.Strings(names)
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "GROUP\tMEMBERS")
			for _, n := range names {
				_, _ = fmt.Fprintf(tw, "%s\t%s\n", n, strings.Join(doc.Groups[n], ", "))
			}
			return tw.Flush()
		}}
	list.Flags().BoolVar(&listJSON, "json", false, "print JSON")

	get := &cobra.Command{Use: "get NAME", Short: "Print a group's members, one per line", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, _, err := readSharedPolicy(cmd, base)
			if err != nil {
				return err
			}
			members, ok := doc.Groups[args[0]]
			if !ok {
				return fmt.Errorf("group %q not found", args[0])
			}
			for _, m := range members {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), m)
			}
			return nil
		}}

	save := func(cmd *cobra.Command, def string, edit func(*policyDoc) error) error {
		n := note
		if n == "" {
			n = def
		}
		rev, err := editSharedPolicy(cmd.Context(), api.New(base()), n, edit)
		if err != nil {
			return err
		}
		printSaved(cmd.OutOrStdout(), rev)
		return nil
	}

	set := &cobra.Command{Use: "set NAME [MEMBER...]", Short: "Create a group or replace its members", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return save(cmd, "set group "+args[0], func(doc *policyDoc) error {
				if doc.Groups == nil {
					doc.Groups = map[string][]string{}
				}
				doc.Groups[args[0]] = append([]string{}, args[1:]...)
				return nil
			})
		}}
	add := &cobra.Command{Use: "add-member NAME MEMBER...", Short: "Add members to a group (creating it if needed)", Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return save(cmd, "add to group "+args[0], func(doc *policyDoc) error {
				if doc.Groups == nil {
					doc.Groups = map[string][]string{}
				}
				for _, m := range args[1:] {
					if !slices.Contains(doc.Groups[args[0]], m) {
						doc.Groups[args[0]] = append(doc.Groups[args[0]], m)
					}
				}
				return nil
			})
		}}
	remove := &cobra.Command{Use: "remove-member NAME MEMBER...", Short: "Remove members from a group", Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return save(cmd, "remove from group "+args[0], func(doc *policyDoc) error {
				members, ok := doc.Groups[args[0]]
				if !ok {
					return fmt.Errorf("group %q not found", args[0])
				}
				doc.Groups[args[0]] = slices.DeleteFunc(members, func(m string) bool { return slices.Contains(args[1:], m) })
				return nil
			})
		}}
	del := &cobra.Command{Use: "delete NAME", Short: "Delete a group", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return save(cmd, "delete group "+args[0], func(doc *policyDoc) error {
				if _, ok := doc.Groups[args[0]]; !ok {
					return fmt.Errorf("group %q not found", args[0])
				}
				delete(doc.Groups, args[0])
				return nil
			})
		}}
	for _, c := range []*cobra.Command{set, add, remove, del} {
		c.Flags().StringVar(&note, "note", "", "note recorded with the revision")
	}
	root.AddCommand(list, get, set, add, remove, del)
	return root
}

func policyRuleCmd(base func() string) *cobra.Command {
	root := &cobra.Command{Use: "rule", Short: "List and edit the policy's nexus rules through the shared policy API (rules are addressed by index)"}
	var note string

	var listJSON bool
	list := &cobra.Command{Use: "list", Short: "List rules", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, rev, err := readSharedPolicy(cmd, base)
			if err != nil {
				return err
			}
			if listJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"revision": rev, "rules": doc.Nexus})
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "INDEX\tPRINCIPALS\tCAPABILITIES")
			for i, r := range doc.Nexus {
				_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\n", i, strings.Join(r.Principals, ", "), strings.Join(r.Capabilities, ", "))
			}
			return tw.Flush()
		}}
	list.Flags().BoolVar(&listJSON, "json", false, "print JSON")

	index := func(doc *policyDoc, s string) (int, error) {
		i, err := strconv.Atoi(s)
		if err != nil || i < 0 || i >= len(doc.Nexus) {
			return 0, fmt.Errorf("rule %q not found (see nexus policy rule list)", s)
		}
		return i, nil
	}

	// pinned returns an index lookup for one edit: on its first call it records the rule at
	// INDEX, and on the calls a 409 retry makes it refuses when a concurrent edit moved or
	// changed that rule, so a retry never overwrites or deletes a different rule.
	pinned := func() func(doc *policyDoc, s string) (int, error) {
		var seen []byte
		return func(doc *policyDoc, s string) (int, error) {
			i, err := index(doc, s)
			if seen == nil {
				if err != nil {
					return 0, err
				}
				seen, err = json.Marshal(doc.Nexus[i])
				return i, err
			}
			if err == nil {
				var cur []byte
				if cur, err = json.Marshal(doc.Nexus[i]); err == nil && string(cur) == string(seen) {
					return i, nil
				}
			}
			return 0, fmt.Errorf("rule %s changed while saving (the policy was edited concurrently); check nexus policy rule list and retry: %w", s, errRuleMoved)
		}
	}

	get := &cobra.Command{Use: "get INDEX", Short: "Print one rule as JSON", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, _, err := readSharedPolicy(cmd, base)
			if err != nil {
				return err
			}
			i, err := index(doc, args[0])
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(doc.Nexus[i])
		}}

	save := func(cmd *cobra.Command, def string, edit func(*policyDoc) error) error {
		n := note
		if n == "" {
			n = def
		}
		rev, err := editSharedPolicy(cmd.Context(), api.New(base()), n, edit)
		if err != nil {
			return err
		}
		printSaved(cmd.OutOrStdout(), rev)
		return nil
	}

	var principals, capabilities []string
	var ruleJSON string
	parseRule := func() (auth.NexusPolicyRule, error) {
		var r auth.NexusPolicyRule
		if ruleJSON != "" {
			if err := json.Unmarshal([]byte(ruleJSON), &r); err != nil {
				return r, fmt.Errorf("--json: %w", err)
			}
		}
		if len(principals) > 0 {
			r.Principals = principals
		}
		if len(capabilities) > 0 {
			r.Capabilities = capabilities
		}
		if len(r.Principals) == 0 || len(r.Capabilities) == 0 {
			return r, errors.New("a rule needs --principal and --capability (or --json)")
		}
		return r, nil
	}
	add := &cobra.Command{Use: "add", Short: "Append a rule", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := parseRule()
			if err != nil {
				return err
			}
			return save(cmd, "add rule", func(doc *policyDoc) error {
				doc.Nexus = append(doc.Nexus, r)
				return nil
			})
		}}
	set := &cobra.Command{Use: "set INDEX", Short: "Replace a rule (fields not given keep their values)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lookup := pinned()
			return save(cmd, "set rule "+args[0], func(doc *policyDoc) error {
				i, err := lookup(doc, args[0])
				if err != nil {
					return err
				}
				r := doc.Nexus[i]
				if ruleJSON != "" {
					r = auth.NexusPolicyRule{}
					if err := json.Unmarshal([]byte(ruleJSON), &r); err != nil {
						return fmt.Errorf("--json: %w", err)
					}
				}
				if len(principals) > 0 {
					r.Principals = principals
				}
				if len(capabilities) > 0 {
					r.Capabilities = capabilities
				}
				doc.Nexus[i] = r
				return nil
			})
		}}
	del := &cobra.Command{Use: "delete INDEX", Short: "Delete a rule", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lookup := pinned()
			return save(cmd, "delete rule "+args[0], func(doc *policyDoc) error {
				i, err := lookup(doc, args[0])
				if err != nil {
					return err
				}
				doc.Nexus = slices.Delete(doc.Nexus, i, i+1)
				return nil
			})
		}}
	for _, c := range []*cobra.Command{add, set} {
		c.Flags().StringSliceVar(&principals, "principal", nil, "principal (repeatable or comma-separated)")
		c.Flags().StringSliceVar(&capabilities, "capability", nil, "capability (repeatable or comma-separated)")
		c.Flags().StringVar(&ruleJSON, "json", "", "the whole rule as JSON (limits, vm_scope, ...)")
	}
	for _, c := range []*cobra.Command{add, set, del} {
		c.Flags().StringVar(&note, "note", "", "note recorded with the revision")
	}
	root.AddCommand(list, get, add, set, del)
	return root
}
