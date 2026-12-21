package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Engines that take every serving setting in one file: "server --config <file>" and nothing
// else. The engine's settings name the file's place in the container (config_file), the
// operator's defaults (config_base) and which settings of the file a job may set
// (allowed_config, config_path_keys). A job gives a config object that is merged over the
// defaults; the daemon renders the merged object as YAML into the job's directory and mounts
// the file read-only. The file is part of the variant: its sha256 goes into the identity.

// EngineConfigFile is the name of the rendered file in the job's directory.
const EngineConfigFile = "engine-config.yaml"

// ConfigFormatYAML is the one format of a config file for now.
const ConfigFormatYAML = "yaml"

// Limits of a job's config object.
const (
	maxConfigLeaves   = 100
	maxConfigDepth    = 8
	maxConfigValueLen = 256
)

var configSegRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)

// ConfigFile says where the engine reads its config file in the container and in which
// format it is written.
type ConfigFile struct {
	ContainerPath string
	Format        string
}

// TakesConfigFile reports whether the engine reads its settings from a config file.
func (e *EngineSettings) TakesConfigFile() bool { return e.Params == ParamsConfigFile }

// TakesFlags reports whether the engine is configured by command line flags.
func (e *EngineSettings) TakesFlags() bool { return e.Params == "" || e.Params == ParamsFlags }

// ConfigPathMatch reports whether a path, as the list of keys taken from the object tree, matches
// the dotted pattern: the same number of segments, each equal to the pattern's, where a "*"
// matches any one key (a key with a '.' in it too). A path is never joined and split again, so
// the key "a.b" is one segment and does not match the pattern a.b.
func ConfigPathMatch(pattern string, segs []string) bool {
	ps := strings.Split(pattern, ".") // a pattern's segments have no '.' (ValidConfigPattern)
	if len(ps) != len(segs) {
		return false
	}
	for i := range ps {
		if ps[i] != "*" && ps[i] != segs[i] {
			return false
		}
	}
	return true
}

// FormatConfigPath writes a path for a message: the keys joined by '.', a key that has a '.'
// (or anything else a bare key does not) in quotes, as in models."qwen3.8-flash-next".max-num-seqs.
func FormatConfigPath(segs []string) string {
	out := make([]string, len(segs))
	for i, k := range segs {
		if configSegRE.MatchString(k) {
			out[i] = k
		} else {
			out[i] = strconv.Quote(k)
		}
	}
	return strings.Join(out, ".")
}

// validConfigKey reports whether k can be a key of a job's config: not empty, at most 128
// bytes, printable characters, no '/' and no NUL.
func validConfigKey(k string) bool {
	if k == "" || len(k) > 128 || !utf8.ValidString(k) {
		return false
	}
	for _, r := range k {
		if r == '/' || r == 0 || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// ValidConfigPattern reports whether s is a dotted path pattern: segments of letters, digits,
// '_' and '-' (or a "*") joined by single dots, at most maxConfigDepth of them.
func ValidConfigPattern(s string) bool {
	segs := strings.Split(s, ".")
	if len(segs) > maxConfigDepth {
		return false
	}
	for _, seg := range segs {
		if seg != "*" && !configSegRE.MatchString(seg) {
			return false
		}
	}
	return true
}

// configRule returns the rule of the first allowed_config pattern that matches p, taking
// the patterns in sorted order so that the answer does not depend on the map.
func (e *EngineSettings) configRule(p []string) (EnvRule, string, bool) {
	for _, pat := range sortedKeys(e.AllowedConfig) {
		if ConfigPathMatch(pat, p) {
			return e.AllowedConfig[pat], pat, true
		}
	}
	return EnvRule{}, "", false
}

// IsConfigPathKey reports whether the value at path p is a model path.
func (e *EngineSettings) IsConfigPathKey(p []string) bool {
	for _, pat := range e.ConfigPathKeys {
		if ConfigPathMatch(pat, p) {
			return true
		}
	}
	return false
}

// ConfigLeaf is one scalar of a config object with its dotted path.
type ConfigLeaf struct {
	Path  []string
	Value any
}

// ConfigLeaves lists the scalars (and lists and nulls, as leaves) of an object in the order of
// their paths.
func ConfigLeaves(m map[string]any) []ConfigLeaf {
	var out []ConfigLeaf
	var walk func(prefix []string, m map[string]any)
	walk = func(prefix []string, m map[string]any) {
		for _, k := range sortedKeys(m) {
			p := append(append([]string{}, prefix...), k)
			if sub, ok := m[k].(map[string]any); ok {
				walk(p, sub)
				continue
			}
			out = append(out, ConfigLeaf{Path: p, Value: m[k]})
		}
	}
	walk(nil, m)
	return out
}

// MergeConfig returns over deep-merged on top of base: two objects merge key by key, any
// other value of over replaces the one of base. Neither argument is changed.
func MergeConfig(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = cloneConfigValue(v)
	}
	for k, v := range over {
		if om, ok := v.(map[string]any); ok {
			if bm, ok := out[k].(map[string]any); ok {
				out[k] = MergeConfig(bm, om)
				continue
			}
		}
		out[k] = cloneConfigValue(v)
	}
	return out
}

func cloneConfigValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return MergeConfig(nil, x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = cloneConfigValue(x[i])
		}
		return out
	}
	return v
}

// configScalarText is the text a rule checks for a scalar leaf; ok is false for a leaf that
// is not a scalar.
func configScalarText(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case float64:
		return formatConfigFloat(x), true
	}
	return "", false
}

// formatConfigFloat writes a non-integral number the same way every time, without an
// exponent.
func formatConfigFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// normalizeConfigNumber gives a number one type: a whole number that fits is an int64, any
// other a float64. The same number is then the same value however it was written (2, 2.0).
func normalizeConfigNumber(f float64) (any, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false
	}
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return int64(f), true
	}
	return f, true
}

// NormalizeConfigValue brings a value read from the configuration file (a YAML decoder gives
// int, float64, nested maps and lists) to the types of a config object: string, bool, int64,
// float64, nil, []any and map[string]any. It returns false for a type it does not know.
func NormalizeConfigValue(v any) (any, bool) {
	switch x := v.(type) {
	case nil, string, bool:
		return x, true
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint, uint32, uint64:
		return normalizeConfigNumber(toFloat(x))
	case float32:
		return normalizeConfigNumber(float64(x))
	case float64:
		return normalizeConfigNumber(x)
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return nil, false
		}
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return n, true
		}
		return normalizeConfigNumber(f)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			n, ok := NormalizeConfigValue(x[i])
			if !ok {
				return nil, false
			}
			out[i] = n
		}
		return out, true
	case map[string]any:
		return NormalizeConfigMap(x)
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			ks, ok := k.(string)
			if !ok {
				return nil, false
			}
			m[ks] = val
		}
		return NormalizeConfigMap(m)
	}
	return nil, false
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case uint:
		return float64(x)
	case uint32:
		return float64(x)
	case uint64:
		return float64(x)
	}
	return 0
}

// NormalizeConfigMap normalizes every value of an object (see NormalizeConfigValue).
func NormalizeConfigMap(m map[string]any) (map[string]any, bool) {
	out := make(map[string]any, len(m))
	for k, v := range m {
		n, ok := NormalizeConfigValue(v)
		if !ok {
			return nil, false
		}
		out[k] = n
	}
	return out, true
}

// parseConfigBlock reads a job's config object of an engine; set is nil for a stored block.
// Every leaf is a string, a number or a boolean and, with a set, matches an allowed_config
// pattern whose rule takes its value, or a config_path_keys pattern and holds a model path.
// The problems name the path.
func parseConfigBlock(raw json.RawMessage, set *EngineSettings) (map[string]any, []string) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, []string{"server.config: an object of settings (nested objects; a setting is a string, a number or true/false)"}
	}
	var errs []string
	leaves := 0
	var walk func(prefix []string, m map[string]any, depth int) map[string]any
	walk = func(prefix []string, m map[string]any, depth int) map[string]any {
		out := map[string]any{}
		for _, k := range sortedKeys(m) {
			p := append(append([]string{}, prefix...), k)
			if !validConfigKey(k) {
				where := "server.config"
				if len(prefix) > 0 {
					where += "." + FormatConfigPath(prefix)
				}
				errs = append(errs, where+": the key "+strconv.Quote(k)+" is not one a job may use (a non-empty name of printable characters, at most 128 bytes, without '/')")
				continue
			}
			switch x := m[k].(type) {
			case map[string]any:
				if depth+1 >= maxConfigDepth {
					errs = append(errs, fmt.Sprintf("server.config.%s: nested deeper than %d levels", FormatConfigPath(p), maxConfigDepth))
					continue
				}
				if len(x) == 0 {
					continue // an empty object sets nothing
				}
				if sub := walk(p, x, depth+1); len(sub) > 0 {
					out[k] = sub
				}
			default:
				leaves++
				v, problem := checkConfigLeaf(p, x, set)
				if problem != "" {
					errs = append(errs, "server.config."+FormatConfigPath(p)+": "+problem)
					continue
				}
				out[k] = v
			}
		}
		return out
	}
	out := walk(nil, doc, 0)
	if leaves > maxConfigLeaves {
		errs = append(errs, fmt.Sprintf("server.config: at most %d settings", maxConfigLeaves))
	}
	if len(errs) > 0 {
		return nil, errs
	}
	if len(out) == 0 {
		return nil, nil // an empty object is the same as none
	}
	return out, nil
}

// checkConfigLeaf checks one scalar of a job's config and returns it normalized.
func checkConfigLeaf(p []string, raw any, set *EngineSettings) (any, string) {
	var v any
	switch x := raw.(type) {
	case string, bool:
		v = x
	case json.Number:
		n, ok := NormalizeConfigValue(x)
		if !ok {
			return nil, "not a number this daemon takes"
		}
		v = n
	case nil:
		return nil, "null is not a setting a job may give (a string, a number or true/false)"
	case []any:
		return nil, "a list is not a setting a job may give (a string, a number or true/false)"
	default:
		return nil, "a string, a number or true/false"
	}
	text, _ := configScalarText(v)
	if len(text) > maxConfigValueLen || strings.ContainsAny(text, "\n\r\x00") {
		return nil, fmt.Sprintf("a value of at most %d characters without a line break", maxConfigValueLen)
	}
	if set == nil {
		return v, ""
	}
	if _, isBase := configLookup(set.ConfigBase, p); isBase {
		switch configLookupKind(set.ConfigBase, p) {
		case "list":
			return nil, "would replace a list of the operator's defaults, which a job may not change"
		case "map":
			return nil, "would replace a group of the operator's defaults with a single value"
		}
	}
	if set.IsConfigPathKey(p) {
		s, ok := v.(string)
		if !ok || !ValidModelRel(s) {
			return nil, "takes a model path relative to the job's models dir (letters, digits and '_.+-' in segments joined by single '/'; no absolute path, no '..', no empty segment)"
		}
		return s, ""
	}
	rule, _, ok := set.configRule(p)
	if !ok {
		return nil, "is not an allowed setting of this engine"
	}
	if why := checkConfigRule(rule, v, text); why != "" {
		return nil, "the value " + why
	}
	return v, ""
}

// checkConfigRule holds a setting to a rule. The file is typed, so a range or a positive
// number takes a number and not a string that looks like one ("4" would render as a quoted
// string a server that expects an integer rejects); a pattern is checked on the text.
func checkConfigRule(r EnvRule, v any, text string) string {
	_, isInt := v.(int64)
	_, isFloat := v.(float64)
	switch {
	case r.Kind == RuleRange && !isInt:
		return fmt.Sprintf("takes an integer from %d to %d (a number, not a string)", r.Min, r.Max)
	case r.Kind == RuleEnum:
		if !r.enumHas(v) {
			return "is not one of " + r.enumWords() + " (the same kind: a string matches a string, a number a number)"
		}
		return ""
	case r.Kind == RulePositive && !isInt && !isFloat:
		return "takes a positive number (a number, not a string)"
	}
	return r.Check(text)
}

// EngineConfigObject is the object written to the engine's config file: the operator's
// config_base with the job's config merged over it, and then, on the merged object, every
// config_path_keys value (from the base or from the job) joined under container_models, as an
// env_path_vars value is. Both the job's and the base's values are checked to be relative model
// paths (a job at submit, the base by config check); one that is not is left as it is here.
func EngineConfigObject(e *EngineSettings, s ServerSpec) map[string]any {
	out := MergeConfig(e.ConfigBase, s.Config)
	for _, l := range ConfigLeaves(out) {
		if str, ok := l.Value.(string); ok && e.IsConfigPathKey(l.Path) && ValidModelRel(str) {
			setConfigPath(out, l.Path, path.Join(e.ContainerModels, str))
		}
	}
	return out
}

func setConfigPath(m map[string]any, segs []string, v any) {
	for _, k := range segs[:len(segs)-1] {
		m = m[k].(map[string]any)
	}
	m[segs[len(segs)-1]] = v
}

// configLookup finds the value of the base at a path of keys.
func configLookup(m map[string]any, segs []string) (any, bool) {
	var cur any = m
	for _, k := range segs {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// configLookupKind says what the base holds at the path: "list", "map" or "" (a scalar or nothing).
func configLookupKind(m map[string]any, segs []string) string {
	switch v, _ := configLookup(m, segs); v.(type) {
	case []any:
		return "list"
	case map[string]any:
		return "map"
	}
	return ""
}

// EngineConfigText is the rendered config file of a job: deterministic YAML (sorted keys, a
// fixed number format), so that the same object is the same bytes.
func EngineConfigText(e *EngineSettings, s ServerSpec) string {
	return RenderConfigYAML(EngineConfigObject(e, s))
}

// RenderConfigYAML writes an object as block-style YAML with sorted keys, two spaces of
// indentation and every string in double quotes (a JSON string is a YAML one).
func RenderConfigYAML(m map[string]any) string {
	if len(m) == 0 {
		return "{}\n"
	}
	var b strings.Builder
	writeYAMLMap(&b, m, 0)
	return b.String()
}

func writeYAMLMap(b *strings.Builder, m map[string]any, indent int) {
	pad := strings.Repeat("  ", indent)
	for _, k := range sortedKeys(m) {
		b.WriteString(pad + yamlKey(k) + ":")
		writeYAMLValue(b, m[k], indent)
	}
}

// writeYAMLValue writes the value after "key:" and the line break.
func writeYAMLValue(b *strings.Builder, v any, indent int) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			b.WriteString(" {}\n")
			return
		}
		b.WriteString("\n")
		writeYAMLMap(b, x, indent+1)
	case []any:
		if len(x) == 0 {
			b.WriteString(" []\n")
			return
		}
		b.WriteString("\n")
		pad := strings.Repeat("  ", indent+1)
		for _, item := range x {
			b.WriteString(pad + "-")
			writeYAMLValue(b, item, indent+1)
		}
	default:
		b.WriteString(" " + yamlScalar(v) + "\n")
	}
}

var plainKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// yamlWords are the plain words YAML 1.1 reads as something else than a string.
var yamlWords = map[string]bool{"y": true, "n": true, "yes": true, "no": true, "on": true, "off": true, "true": true, "false": true, "null": true}

func yamlKey(k string) string {
	if plainKeyRE.MatchString(k) && !yamlWords[strings.ToLower(k)] {
		return k
	}
	return yamlString(k)
}

func yamlString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

func yamlScalar(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return yamlString(x)
	case bool:
		return strconv.FormatBool(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return formatConfigFloat(x)
	}
	return yamlString(fmt.Sprint(v))
}

// EngineConfigSHA is the sha256 of the rendered file.
func EngineConfigSHA(text string) string { return SHA256Text(text) }

// validateConfigFile checks the settings that exist for the config_file kind of engine and
// the ones that must not be there for the others.
func (e *EngineSettings) validateConfigFile() error {
	if !e.TakesConfigFile() {
		if e.ConfigFile != nil || len(e.ConfigBase) > 0 || len(e.AllowedConfig) > 0 || len(e.ConfigPathKeys) > 0 {
			return fmt.Errorf("config_file, config_base, allowed_config and config_path_keys are for an engine with params: config_file")
		}
		for _, w := range e.Command {
			if strings.Contains(w, "{config}") {
				return fmt.Errorf("command: {config} is for an engine with params: config_file")
			}
		}
		return nil
	}
	if len(e.AllowedFlags) > 0 || len(e.ModelFlags) > 0 || len(e.FlagRanges) > 0 || len(e.AllowedRPCPeers) > 0 {
		return fmt.Errorf("allowed_flags, model_flags, flag_ranges and allowed_rpc_peers are for an engine with params: flags")
	}
	if len(e.AllowedEnv) > 0 || len(e.ForbiddenEnvNames) > 0 || len(e.EnvPathVars) > 0 {
		return fmt.Errorf("allowed_env, forbidden_env and env_path_vars are for an engine with params: env")
	}
	cf := e.ConfigFile
	switch {
	case cf == nil:
		return fmt.Errorf("config_file: required for params: config_file ({container_path: /etc/engine/config.yaml, format: yaml})")
	case cf.Format != ConfigFormatYAML:
		return fmt.Errorf("config_file.format: yaml (the only format for now)")
	case !strings.HasPrefix(cf.ContainerPath, "/") || !cPathRE.MatchString(cf.ContainerPath) || path.Clean(cf.ContainerPath) != cf.ContainerPath || cf.ContainerPath == "/":
		return fmt.Errorf("config_file.container_path: an absolute path in the container")
	case cf.ContainerPath == e.ContainerModels || strings.HasPrefix(cf.ContainerPath, e.ContainerModels+"/") || strings.HasPrefix(e.ContainerModels, cf.ContainerPath+"/"):
		return fmt.Errorf("config_file.container_path: %q lies in or around container_models %q", cf.ContainerPath, e.ContainerModels)
	}
	for _, m := range e.ExtraMounts {
		if m.To == cf.ContainerPath || strings.HasPrefix(m.To, cf.ContainerPath+"/") || strings.HasPrefix(cf.ContainerPath, m.To+"/") {
			return fmt.Errorf("config_file.container_path: %q lies in or around the extra mount %q", cf.ContainerPath, m.To)
		}
	}
	if len(e.AllowedConfig) == 0 && len(e.ConfigPathKeys) == 0 {
		return fmt.Errorf("allowed_config: an engine with params: config_file needs at least one setting a job may give")
	}
	for _, pat := range sortedKeys(e.AllowedConfig) {
		if !ValidConfigPattern(pat) {
			return fmt.Errorf("allowed_config: %q is not a dotted path (segments of letters, digits, '_' and '-' or '*', joined by '.')", pat)
		}
		if err := e.AllowedConfig[pat].Validate(); err != nil {
			return fmt.Errorf("allowed_config.%s: %v", pat, err)
		}
		for _, pk := range e.ConfigPathKeys {
			if pk == pat {
				return fmt.Errorf("allowed_config: %q is in config_path_keys too (a path key has no rule)", pat)
			}
		}
	}
	for _, pat := range e.ConfigPathKeys {
		if !ValidConfigPattern(pat) {
			return fmt.Errorf("config_path_keys: %q is not a dotted path", pat)
		}
	}
	return e.validateConfigBase()
}

// validateConfigBase checks the operator's defaults: any key may be there, but where a key
// matches an allowed_config pattern its value takes that pattern's rule. A key may not have
// a '.' (it could not be addressed by a path).
func (e *EngineSettings) validateConfigBase() error {
	var bad func(prefix []string, m map[string]any) error
	bad = func(prefix []string, m map[string]any) error {
		for _, k := range sortedKeys(m) {
			p := append(append([]string{}, prefix...), k)
			if !validConfigKey(k) {
				return fmt.Errorf("config_base.%s: a key is a non-empty name of printable characters, at most 128 bytes, without '/'", FormatConfigPath(p))
			}
			if sub, ok := m[k].(map[string]any); ok {
				if err := bad(p, sub); err != nil {
					return err
				}
				continue
			}
			if e.IsConfigPathKey(p) {
				if str, ok := m[k].(string); !ok || !ValidModelRel(str) {
					return fmt.Errorf("config_base.%s: a config_path_keys value is a model path relative to the models root (letters, digits and '_.+-' in segments joined by single '/'; no absolute path, no '..', no empty segment)", FormatConfigPath(p))
				}
				continue
			}
			text, scalar := configScalarText(m[k])
			if rule, pat, ok := e.configRule(p); ok && scalar {
				if why := checkConfigRule(rule, m[k], text); why != "" {
					return fmt.Errorf("config_base.%s: the value %s (allowed_config.%s)", FormatConfigPath(p), why, pat)
				}
			} else if ok && !scalar {
				return fmt.Errorf("config_base.%s: allowed_config.%s takes a string, a number or true/false", FormatConfigPath(p), pat)
			}
		}
		return nil
	}
	return bad(nil, e.ConfigBase)
}
