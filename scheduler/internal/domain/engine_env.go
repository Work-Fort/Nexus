package domain

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Engines that are configured by environment variables, and engines that mount one
// directory of the models root instead of all of it. Both are settings of an engine of the
// configuration; the job only fills in what the settings allow. The argv and the mounts are
// built here, from the settings and the job's spec alone; the machine adapter only runs them.

// How an engine takes the job's settings.
const (
	ParamsFlags = "flags" // the job's "flags" go on the server's command line (the default)
	ParamsEnv   = "env"   // the job's "env" become -e NAME=value of the container
	// ParamsConfigFile: the job's "config" is merged over the engine's config_base and rendered
	// as a file the server reads (see engine_config.go)
	ParamsConfigFile = "config_file"
)

// Where the models mount comes from.
const (
	MountRoot   = "root"    // the whole models root (the default)
	MountJobDir = "job_dir" // the one directory the job names with models_dir
)

// Limits of a job's env block.
const (
	maxEnvVars     = 40
	maxEnvValueLen = 256
	maxExtraMounts = 8
)

var (
	engineNameRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,38}[a-z0-9]$|^[a-z]$`)
	engineEnvNameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	rangeIntRE      = regexp.MustCompile(`^[0-9]{1,9}$`)
	positiveRE      = regexp.MustCompile(`^[0-9]{1,15}(\.[0-9]{1,15})?$`)
)

// ValidEngineName reports whether s can name an engine: lower case letters, digits and
// single dashes, starting with a letter.
func ValidEngineName(s string) bool { return engineNameRE.MatchString(s) && !strings.Contains(s, "--") }

// EngineNames lists the engines the policy configures, sorted.
func (p *Policy) EngineNames() []string {
	if p == nil {
		return nil
	}
	return sortedKeys(p.Engines)
}

// EnvRule says what a value of an allowed environment variable may be. Exactly one of the
// three kinds: a regular expression that matches the whole value, an integer range, or a
// positive number.
type EnvRule struct {
	Kind    string // "pattern", "range" or "positive"
	Pattern string // Kind pattern: starts with ^ and ends with $
	Min     int    // Kind range: inclusive
	Max     int
	// Enum (Kind enum): the values a setting may have, each a string, a number or a boolean
	// (string, int64, float64 or bool). An environment variable is compared as text; a config
	// setting is typed: a string matches a string and a number a number, so 4 is not "4".
	Enum []any
}

// The kinds of an EnvRule.
const (
	RulePattern  = "pattern"
	RuleRange    = "range"
	RulePositive = "positive"
	RuleEnum     = "enum"
)

// Validate checks the rule as the configuration gives it.
func (r EnvRule) Validate() error {
	switch r.Kind {
	case RulePattern:
		if !strings.HasPrefix(r.Pattern, "^") || !strings.HasSuffix(r.Pattern, "$") || len(r.Pattern) > 200 {
			return fmt.Errorf("a pattern starts with ^ and ends with $ and has at most 200 characters")
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			return fmt.Errorf("a pattern that compiles: %v", err)
		}
	case RuleRange:
		if r.Min > r.Max || r.Min < 0 {
			return fmt.Errorf("a range [low, high] of integers from 0, low not above high")
		}
	case RulePositive:
	case RuleEnum:
		if len(r.Enum) == 0 || len(r.Enum) > 100 {
			return fmt.Errorf("an enum of 1 to 100 values")
		}
		for _, v := range r.Enum {
			text, ok := configScalarText(v)
			if !ok || len(text) > maxConfigValueLen || strings.ContainsAny(text, "\n\r\x00") {
				return fmt.Errorf("an enum of strings, numbers and true/false (a string of at most %d characters without a line break)", maxConfigValueLen)
			}
		}
	default:
		return fmt.Errorf("exactly one of pattern, range, positive_number or enum")
	}
	return nil
}

// Check says what is wrong with value, or "" when the rule accepts it.
func (r EnvRule) Check(v string) string {
	switch r.Kind {
	case RulePattern:
		if re, err := regexp.Compile(r.Pattern); err != nil || !re.MatchString(v) {
			return "does not match the pattern " + r.Pattern
		}
	case RuleRange:
		n, err := strconv.Atoi(v)
		if err != nil || !rangeIntRE.MatchString(v) {
			return fmt.Sprintf("takes an integer from %d to %d", r.Min, r.Max)
		}
		if n < r.Min || n > r.Max {
			return fmt.Sprintf("is %d; this daemon allows %d to %d", n, r.Min, r.Max)
		}
	case RuleEnum:
		for _, e := range r.Enum {
			if text, _ := configScalarText(e); text == v {
				return ""
			}
		}
		return "is not one of " + r.enumWords()
	case RulePositive:
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || !positiveRE.MatchString(v) || f <= 0 {
			return "takes a positive number"
		}
	}
	return ""
}

// Describe is the rule in words, for the job format.
func (r EnvRule) Describe() string {
	switch r.Kind {
	case RulePattern:
		return "matches " + r.Pattern
	case RuleRange:
		return fmt.Sprintf("an integer from %d to %d", r.Min, r.Max)
	case RuleEnum:
		return "one of " + r.enumWords()
	}
	return "a positive number"
}

// enumWords lists the values of an enum rule: strings in quotes, numbers and booleans bare.
func (r EnvRule) enumWords() string {
	out := make([]string, len(r.Enum))
	for i, v := range r.Enum {
		text, _ := configScalarText(v)
		if _, isStr := v.(string); isStr {
			text = strconv.Quote(text)
		}
		out[i] = text
	}
	return strings.Join(out, ", ")
}

// enumHas reports whether a typed value is one of the enum's: the same kind and the same value.
func (r EnvRule) enumHas(v any) bool {
	for _, e := range r.Enum {
		if e == v {
			return true
		}
	}
	return false
}

// EngineMount is one mount of an engine's container as the job sees it: the directory under
// the models root ("" is the root itself) and where it is in the container. Every mount is
// read-only.
type EngineMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// ExtraMount is a configured mount: From is relative to the job's models_dir.
type ExtraMount struct {
	From string
	To   string
}

// ForbiddenEnv reports whether name is one the engine forbids: an exact name, or a prefix
// when the entry ends with "*".
func (e *EngineSettings) ForbiddenEnv(name string) bool {
	for _, f := range e.ForbiddenEnvNames {
		if f == name || (strings.HasSuffix(f, "*") && strings.HasPrefix(name, strings.TrimSuffix(f, "*"))) {
			return true
		}
	}
	return false
}

// IsEnvPathVar reports whether the value of name is a path in the models dir.
func (e *EngineSettings) IsEnvPathVar(name string) bool { return contains(e.EnvPathVars, name) }

// TakesEnv reports whether the engine is configured by environment variables.
func (e *EngineSettings) TakesEnv() bool { return e.Params == ParamsEnv }

// JobDirMount reports whether the engine mounts one directory the job names.
func (e *EngineSettings) JobDirMount() bool { return e.ModelsMount == MountJobDir }

// validateEnvSettings checks the settings that exist for the env kind of engine, and the
// ones that must not be there for the other.
func (e *EngineSettings) validateParams() error {
	switch e.Params {
	case ParamsConfigFile:
		// checked by validateConfigFile
	case "", ParamsFlags:
		if len(e.AllowedEnv) > 0 || len(e.ForbiddenEnvNames) > 0 || len(e.EnvPathVars) > 0 {
			return fmt.Errorf("allowed_env, forbidden_env and env_path_vars are for an engine with params: env")
		}
	case ParamsEnv:
		if len(e.AllowedFlags) > 0 || len(e.ModelFlags) > 0 || len(e.FlagRanges) > 0 || len(e.AllowedRPCPeers) > 0 {
			return fmt.Errorf("allowed_flags, model_flags, flag_ranges and allowed_rpc_peers are for an engine with params: flags")
		}
		if len(e.AllowedEnv) == 0 && len(e.EnvPathVars) == 0 {
			return fmt.Errorf("allowed_env: an engine with params: env needs at least one variable a job may set")
		}
	default:
		return fmt.Errorf("params: flags, env or config_file")
	}
	for _, f := range e.ForbiddenEnvNames {
		if !engineEnvNameRE.MatchString(strings.TrimSuffix(f, "*")) {
			return fmt.Errorf("forbidden_env: %q is not a variable name (or a prefix with a trailing *)", f)
		}
	}
	for _, name := range sortedKeys(e.AllowedEnv) {
		switch {
		case !engineEnvNameRE.MatchString(name):
			return fmt.Errorf("allowed_env: %q is not a variable name (capital letters, digits and '_')", name)
		case e.ForbiddenEnv(name):
			return fmt.Errorf("allowed_env: %q is forbidden_env too", name)
		case e.IsEnvPathVar(name):
			return fmt.Errorf("allowed_env: %q is in env_path_vars too (a path variable has no rule)", name)
		}
		if err := e.AllowedEnv[name].Validate(); err != nil {
			return fmt.Errorf("allowed_env.%s: %v", name, err)
		}
	}
	for _, name := range e.EnvPathVars {
		switch {
		case !engineEnvNameRE.MatchString(name):
			return fmt.Errorf("env_path_vars: %q is not a variable name", name)
		case e.ForbiddenEnv(name):
			return fmt.Errorf("env_path_vars: %q is forbidden_env", name)
		}
	}
	return nil
}

// validateMounts checks models_mount and extra_mounts.
func (e *EngineSettings) validateMounts() error {
	switch e.ModelsMount {
	case "", MountRoot:
		if len(e.ExtraMounts) > 0 {
			return fmt.Errorf("extra_mounts: they are relative to the job's models dir, so they need models_mount: job_dir")
		}
	case MountJobDir:
	default:
		return fmt.Errorf("models_mount: root or job_dir")
	}
	if len(e.ExtraMounts) > maxExtraMounts {
		return fmt.Errorf("extra_mounts: at most %d", maxExtraMounts)
	}
	seen := map[string]bool{}
	for _, m := range e.ExtraMounts {
		switch {
		case !ValidModelRel(m.From):
			return fmt.Errorf("extra_mounts: from %q is a path relative to the job's models dir (no absolute path, no '..')", m.From)
		case !strings.HasPrefix(m.To, "/") || !cPathRE.MatchString(m.To) || path.Clean(m.To) != m.To:
			return fmt.Errorf("extra_mounts: to %q is an absolute path in the container", m.To)
		case m.To == e.ContainerModels || strings.HasPrefix(m.To, e.ContainerModels+"/") || strings.HasPrefix(e.ContainerModels, m.To+"/"):
			return fmt.Errorf("extra_mounts: to %q lies in or around container_models %q", m.To, e.ContainerModels)
		case seen[m.To]:
			return fmt.Errorf("extra_mounts: to %q is used twice", m.To)
		}
		seen[m.To] = true
	}
	return nil
}

// ModelsSource is the host directory the engine's models mount is made from: the models
// root, or the job's directory under it.
func (e *EngineSettings) ModelsSource(s ServerSpec) string {
	if e.JobDirMount() && s.ModelsDir != "" {
		return path.Join(e.ModelsRootHost, s.ModelsDir)
	}
	return e.ModelsRootHost
}

// EngineMounts lists the mounts a job's engine gets, without any host path: the models
// mount first, then the extra mounts. All of them are read-only.
func EngineMounts(e *EngineSettings, s ServerSpec) []EngineMount {
	out := []EngineMount{{Source: "", Target: e.ContainerModels, ReadOnly: true}}
	if e.JobDirMount() {
		out[0].Source = s.ModelsDir
		for _, m := range e.ExtraMounts {
			out = append(out, EngineMount{Source: path.Join(s.ModelsDir, m.From), Target: m.To, ReadOnly: true})
		}
	}
	return out
}

// EngineDirs lists the directories under the models root a job's engine needs to exist,
// relative to it: the job's models_dir and the extra mounts' sources.
func EngineDirs(e *EngineSettings, s ServerSpec) []string {
	if !e.JobDirMount() {
		return nil
	}
	out := []string{s.ModelsDir}
	for _, m := range e.ExtraMounts {
		out = append(out, path.Join(s.ModelsDir, m.From))
	}
	return out
}

// EnvValue is the value a job's env variable has in the container: a path variable's value
// is joined under container_models.
func EnvValue(e *EngineSettings, name, value string) string {
	if e.IsEnvPathVar(name) {
		return path.Join(e.ContainerModels, value)
	}
	return value
}

// SortedEnv returns the names of the job's env variables in a fixed order.
func (s ServerSpec) SortedEnv() []string { return sortedKeys(s.Env) }

// parseEnvBlock reads a job's env block of an engine; set is nil for a stored block.
func parseEnvBlock(raw json.RawMessage, set *EngineSettings) (map[string]string, []string) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil || len(doc) > maxEnvVars {
		return nil, []string{fmt.Sprintf("server.env: a map of variable name to value (0 to %d)", maxEnvVars)}
	}
	var errs []string
	out := map[string]string{}
	for _, name := range sortedKeys(doc) {
		v, problem := parseEnvValue(name, doc[name], set)
		if problem != "" {
			errs = append(errs, problem)
			continue
		}
		out[name] = v
	}
	if len(out) == 0 {
		// an empty map is the same as no env block at all
		return nil, errs
	}
	return out, errs
}

// parseEnvValue checks one variable; the problem is "" when it is fine.
func parseEnvValue(name string, raw json.RawMessage, set *EngineSettings) (string, string) {
	if !engineEnvNameRE.MatchString(name) {
		return "", "server.env: " + strconv.Quote(name) + " is not a variable name (capital letters, digits and '_')"
	}
	if set != nil && set.ForbiddenEnv(name) {
		return "", "server.env: " + name + " is forbidden on this engine and may not be set by a job"
	}
	if set != nil && !contains(set.EnvPathVars, name) {
		if _, ok := set.AllowedEnv[name]; !ok {
			return "", "server.env: " + name + " is not an allowed variable of this engine"
		}
	}
	var v string
	if s := strings.TrimSpace(string(raw)); regexp.MustCompile(`^-?[0-9]{1,18}$`).MatchString(s) {
		v = s
	} else if json.Unmarshal(raw, &v) != nil {
		return "", "server.env: the value of " + name + " is a string or an integer"
	}
	switch {
	case v == "":
		return "", "server.env: the value of " + name + " is empty"
	case len(v) > maxEnvValueLen:
		return "", fmt.Sprintf("server.env: the value of %s is longer than %d characters", name, maxEnvValueLen)
	case strings.ContainsAny(v, "\n\r\x00"):
		return "", "server.env: the value of " + name + " has a line break or a NUL"
	}
	if set != nil {
		if set.IsEnvPathVar(name) {
			if !ValidModelRel(v) {
				return "", "server.env: " + name + " takes a path relative to the job's models dir (letters, digits and '_.+-' in segments joined by single '/'; no absolute path, no '..', no empty segment)"
			}
		} else if why := set.AllowedEnv[name].Check(v); why != "" {
			return "", "server.env: the value of " + name + " " + why
		}
	}
	return v, ""
}

// engineArgvTail adds, after the image, nothing; it is the part of the podman line that
// comes from the env and the mounts: the extra mounts and the -e words.
func engineMountAndEnvArgs(e *EngineSettings, s ServerSpec) []string {
	var out []string
	if e.JobDirMount() {
		for _, m := range e.ExtraMounts {
			out = append(out, "-v", path.Join(e.ModelsRootHost, s.ModelsDir, m.From)+":"+m.To+":ro")
		}
	}
	names := s.SortedEnv()
	sort.Strings(names)
	for _, name := range names {
		out = append(out, "-e", name+"="+EnvValue(e, name, s.Env[name]))
	}
	return out
}
