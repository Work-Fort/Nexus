// SPDX-License-Identifier: Apache-2.0

// Package skills holds the usage guides for agents that are built into the
// nexus binary ("nexus skills"). Each is a Markdown file with YAML frontmatter.
package skills

import (
	"embed"
	"errors"
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed docs/*.md
var files embed.FS

// Skill is one embedded guide.
type Skill struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Content is the whole document, frontmatter included.
	Content string `json:"-"`
}

var all = mustLoad()

// List returns the skills, sorted by name.
func List() []Skill { return append([]Skill(nil), all...) }

// Get returns the named skill.
func Get(name string) (Skill, bool) {
	for _, s := range all {
		if s.Name == name {
			return s, true
		}
	}
	return Skill{}, false
}

// mustLoad panics on a malformed document: they are compiled in, so that is a
// bug that any test run finds.
func mustLoad() []Skill {
	entries, err := files.ReadDir("docs")
	if err != nil {
		panic(fmt.Sprintf("skills: %v", err))
	}
	out := make([]Skill, 0, len(entries))
	for _, e := range entries {
		raw, err := files.ReadFile("docs/" + e.Name())
		if err != nil {
			panic(fmt.Sprintf("skills: %v", err))
		}
		s, err := parse(string(raw))
		if err != nil {
			panic(fmt.Sprintf("skills: %s: %v", e.Name(), err))
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func parse(doc string) (Skill, error) {
	rest, ok := strings.CutPrefix(doc, "---\n")
	if !ok {
		return Skill{}, errors.New("no frontmatter")
	}
	front, body, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return Skill{}, errors.New("frontmatter is not closed")
	}
	var meta struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if err := yaml.Unmarshal([]byte(front), &meta); err != nil {
		return Skill{}, fmt.Errorf("frontmatter: %w", err)
	}
	switch {
	case meta.Name == "":
		return Skill{}, errors.New("name is empty")
	case meta.Description == "" || strings.ContainsAny(meta.Description, "\t\n"):
		return Skill{}, errors.New("description must be one non-empty line without tabs")
	case strings.TrimSpace(body) == "":
		return Skill{}, errors.New("body is empty")
	}
	return Skill{Name: meta.Name, Description: meta.Description, Content: doc}, nil
}
