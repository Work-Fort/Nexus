// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/skills"
)

const skillsHelperEnv = "TEST_SKILLS_HELPER"

// TestSkillsHelper is not a test: runOffline runs it in a process of its own,
// to go through the real Execute with another environment.
func TestSkillsHelper(t *testing.T) {
	if os.Getenv(skillsHelperEnv) == "" {
		t.Skip("helper process")
	}
	for i, a := range os.Args {
		if a == "--" {
			rootCmd.SetArgs(os.Args[i+1:])
			break
		}
	}
	Execute()
	os.Exit(0)
}

// runOffline runs nexus with home, config and state directories that can't be
// created, also by root: their parent is a regular file.
func runOffline(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	return runWithDirs(t, blocked, args...)
}

func runWithDirs(t *testing.T, dir string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestSkillsHelper$", "--"}, args...)...)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "NEXUS_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, skillsHelperEnv+"=1", "HOME="+dir,
		"XDG_STATE_HOME="+filepath.Join(dir, "state"), "XDG_CONFIG_HOME="+filepath.Join(dir, "config"))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

func TestSkillsListOffline(t *testing.T) {
	t.Parallel()
	out, stderr, err := runOffline(t, "skills", "list")
	if err != nil {
		t.Fatalf("skills list: %v\n%s", err, stderr)
	}
	var want strings.Builder
	for _, s := range skills.List() {
		want.WriteString(s.Name + "\t" + s.Description + "\n")
	}
	if out != want.String() {
		t.Errorf("output:\n%s\nwant:\n%s", out, want.String())
	}
}

func TestSkillsListJSONOffline(t *testing.T) {
	t.Parallel()
	out, stderr, err := runOffline(t, "skills", "list", "--json")
	if err != nil {
		t.Fatalf("skills list --json: %v\n%s", err, stderr)
	}
	var got []map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	list := skills.List()
	if len(got) != len(list) {
		t.Fatalf("%d skills, want %d", len(got), len(list))
	}
	for i, s := range list {
		if len(got[i]) != 2 || got[i]["name"] != s.Name || got[i]["description"] != s.Description {
			t.Errorf("entry %d = %v", i, got[i])
		}
	}
}

func TestSkillsShowOffline(t *testing.T) {
	t.Parallel()
	for _, s := range skills.List() {
		out, stderr, err := runOffline(t, "skills", "show", s.Name)
		if err != nil {
			t.Fatalf("skills show %s: %v\n%s", s.Name, err, stderr)
		}
		if out != s.Content {
			t.Errorf("skills show %s does not print the document as it is", s.Name)
		}
	}
}

func TestSkillsShowUnknown(t *testing.T) {
	t.Parallel()
	out, stderr, err := runOffline(t, "skills", "show", "nope")
	if err == nil || out != "" {
		t.Errorf("err = %v, stdout = %q; want a failure and no output", err, out)
	}
	if !strings.Contains(stderr, `unknown skill "nope" (available: nexus-cli, nexus-cluster, nexus-jobs, nexus-vms)`) {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestSkillsTouchesNoFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, stderr, err := runWithDirs(t, dir, "skills", "list"); err != nil {
		t.Fatalf("skills list: %v\n%s", err, stderr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("skills list created %v", entries)
	}
}

// TestSkillsCommandsExist looks up every nexus command line in the guides, in
// sh blocks and inline code, in the real command tree.
func TestSkillsCommandsExist(t *testing.T) {
	block := regexp.MustCompile("(?s)```sh\n(.*?)```")
	inline := regexp.MustCompile("`(nexus [^`\n]+)`")
	for _, s := range skills.List() {
		var lines []string
		for _, m := range block.FindAllStringSubmatch(s.Content, -1) {
			for _, l := range strings.Split(strings.ReplaceAll(m[1], "\\\n", " "), "\n") {
				if strings.HasPrefix(l, "nexus ") {
					lines = append(lines, l)
				}
			}
		}
		for _, m := range inline.FindAllStringSubmatch(s.Content, -1) {
			lines = append(lines, m[1])
		}
		if len(lines) == 0 {
			t.Errorf("%s: no commands found", s.Name)
		}
		for _, l := range lines {
			checkCommandLine(t, s.Name, l)
		}
	}
}

func checkCommandLine(t *testing.T, skill, line string) {
	t.Helper()
	var args []string
	for _, f := range strings.Fields(line)[1:] {
		if f == "#" || f == "|" || f == "--" { // a comment, a pipe, or a command in a VM
			break
		}
		args = append(args, f)
	}
	cmd, _, err := rootCmd.Find(args)
	if err != nil {
		t.Errorf("%s: %q: %v", skill, line, err)
		return
	}
	if !cmd.Runnable() {
		t.Errorf("%s: %q: no such subcommand of %q", skill, line, cmd.CommandPath())
		return
	}
	cmd.InheritedFlags() // adds the parents' persistent flags to cmd.Flags()
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		switch {
		case strings.HasPrefix(name, "--"):
			if cmd.Flags().Lookup(name[2:]) == nil {
				t.Errorf("%s: %q: %s has no flag %s", skill, line, cmd.CommandPath(), name)
			}
		case len(name) == 2 && name[0] == '-':
			if cmd.Flags().ShorthandLookup(name[1:]) == nil {
				t.Errorf("%s: %q: %s has no flag %s", skill, line, cmd.CommandPath(), name)
			}
		}
	}
}

func TestSkillsShowCluster(t *testing.T) {
	t.Parallel()
	out, stderr, err := runOffline(t, "skills", "show", "nexus-cluster")
	if err != nil {
		t.Fatalf("skills show nexus-cluster: %v\n%s", err, stderr)
	}
	for _, want := range []string{"name: nexus-cluster", "nexus-witness", "nexus node lend", "GET /v1/cluster/consensus"} {
		if !strings.Contains(out, want) {
			t.Errorf("nexus-cluster does not mention %q", want)
		}
	}
	list, stderr, err := runOffline(t, "skills", "list")
	if err != nil {
		t.Fatalf("skills list: %v\n%s", err, stderr)
	}
	if !strings.Contains(list, "nexus-cluster\t") {
		t.Errorf("skills list has no nexus-cluster:\n%s", list)
	}
}
