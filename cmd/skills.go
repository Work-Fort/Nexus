// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/internal/skills"
)

func newSkillsCmd() *cobra.Command {
	skillsCmd := &cobra.Command{
		Use:   "skills",
		Short: "List and show the usage guides for agents built into this binary",
		Args:  cobra.NoArgs,
		// Works offline: no configuration, state directory or log file.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	}

	var asJSON bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List the guides, one name and description per line, separated by a tab",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			list := skills.List()
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(list)
			}
			for _, s := range list {
				if _, err := fmt.Fprintf(out, "%s\t%s\n", s.Name, s.Description); err != nil {
					return err
				}
			}
			return nil
		},
	}
	listCmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of {name, description}")

	showCmd := &cobra.Command{
		Use:   "show <name>",
		Short: "Print a guide's Markdown document",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, ok := skills.Get(args[0])
			if !ok {
				var names []string
				for _, s := range skills.List() {
					names = append(names, s.Name)
				}
				return fmt.Errorf("unknown skill %q (available: %s)", args[0], strings.Join(names, ", "))
			}
			_, err := fmt.Fprint(cmd.OutOrStdout(), s.Content)
			return err
		},
	}

	skillsCmd.AddCommand(listCmd, showCmd)
	return skillsCmd
}
