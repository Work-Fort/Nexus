package domain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// An EngineState is a named set of settings for one configured engine: the image tag, the
// flags or variables, the models directory. A job refers to it by name and may override
// parts. Like a Gufo state it is a row and nothing else: no name means anything to the
// program. Unlike a Gufo state it is never run while the queue is idle: it only fills in a
// job's server block.
type EngineState struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Server      ServerSpec `json:"server"`
	// Hash identifies the content of Server: a job that used the state records it.
	Hash      string        `json:"hash"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
	Verify    *EngineVerify `json:"verify,omitempty"` // the last check; nil when the state was not checked since it changed
}

// EngineVerify is the result of checking an engine state against the configuration and the
// test machine.
type EngineVerify struct {
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
	Problems []string  `json:"problems,omitempty"`
}

// EngineStateRef is what a job records of the state it used: the name, the content hash at
// the time, and the overrides the job put on top (a server block's own keys, as given).
type EngineStateRef struct {
	Name      string          `json:"name"`
	Hash      string          `json:"hash"`
	Overrides json.RawMessage `json:"overrides,omitempty"`
}

// EngineStateStore keeps the engine states.
type EngineStateStore interface {
	// PutEngineState creates or replaces a state (clearing its last check); it reports
	// whether it was created.
	PutEngineState(ctx context.Context, s *EngineState) (bool, error)
	GetEngineState(ctx context.Context, name string) (*EngineState, error)
	// ListEngineStates returns one page in name order and the total number.
	ListEngineStates(ctx context.Context, limit, offset int) ([]*EngineState, int, error)
	DeleteEngineState(ctx context.Context, name string) error
	// SetEngineVerify stores a check's result when the state still has the hash that was
	// checked; it reports whether it did.
	SetEngineVerify(ctx context.Context, name, hash string, v EngineVerify) (bool, error)
}

// ValidEngineStateName reports whether s can name an engine state: the rule for job ids.
func ValidEngineStateName(s string) bool { return ValidID(s) }

// EngineStateHash identifies the content of a server block.
func EngineStateHash(s ServerSpec) string {
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ParseEngineStateDoc reads {"description": ..., "server": ...}. The server block must name a
// configured engine and is checked by the rules of a job's server block.
func ParseEngineStateDoc(raw []byte, p *Policy) (string, ServerSpec, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", ServerSpec{}, &ValidationError{What: "engine state", Problems: []string{"an engine state is a JSON object with description and server"}}
	}
	var problems []string
	for k := range doc {
		if k != "description" && k != "server" && k != "name" {
			problems = append(problems, "unknown field "+safeKey(k)+": an engine state has name, description and server")
		}
	}
	desc := ""
	if rawDesc, ok := doc["description"]; ok {
		if json.Unmarshal(rawDesc, &desc) != nil || !validDescription(desc) {
			problems = append(problems, fmt.Sprintf("description: one line of at most %d bytes", MaxStateDescription))
		}
	}
	desc = strings.TrimSpace(desc)
	var server ServerSpec
	if rawServer, ok := doc["server"]; ok {
		var more []string
		var obj map[string]json.RawMessage
		switch {
		case json.Unmarshal(rawServer, &obj) != nil || obj == nil:
			more = []string{`server: an object with engine, image_tag and the flags or env of that engine`}
		case obj["engine"] == nil:
			more = []string{"server.engine: required: the name of a configured engine" + engineChoices(p)}
		case obj["engine_state"] != nil:
			more = []string{"server.engine_state: an engine state cannot refer to another"}
		default:
			// image_name is set by the daemon from the engine's configuration and is part of what a
			// stored state shows: a document that was copied from a listing may carry it
			delete(obj, "image_name")
			plain, _ := json.Marshal(obj)
			server, more = parseServer(plain, p)
		}
		problems = append(problems, more...)
	} else {
		problems = append(problems, "server: an object with engine, image_tag and the flags or env of that engine")
	}
	if len(problems) > 0 {
		return "", ServerSpec{}, &ValidationError{What: "engine state", Problems: problems}
	}
	return desc, server, nil
}

// CheckEngineServer checks a stored engine server block against the policy as it is now (the
// configuration may have changed since it was stored) and returns the problems.
func CheckEngineServer(s ServerSpec, p *Policy) []string {
	b, err := json.Marshal(s)
	if err != nil {
		return []string{"server: cannot be read"}
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(b, &doc) != nil {
		return []string{"server: cannot be read"}
	}
	delete(doc, "image_name") // set by the daemon from the configuration
	b, _ = json.Marshal(doc)
	_, problems := parseServer(b, p)
	return problems
}

// engineOverrideKeys are the keys a job's server block may give next to engine_state.
var engineOverrideKeys = []string{"engine_state", "image_tag", "flags", "env", "config", "models_dir", "memory_gib", "worker"}

// ServerEngineState reads the engine_state name out of a job's server block. ok is false when
// the block is not an object or does not have the key; a name that is not a string is an error.
func ServerEngineState(server json.RawMessage) (name string, ok bool, err error) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(server, &obj) != nil || obj == nil {
		return "", false, nil
	}
	v, has := obj["engine_state"]
	if !has {
		return "", false, nil
	}
	if json.Unmarshal(v, &name) != nil || !ValidEngineStateName(name) {
		return "", true, &ValidationError{Problems: []string{"server.engine_state: the name of an engine state"}}
	}
	return name, true, nil
}

// ResolveEngineServer puts a job's overrides on top of the state's settings. server is the job's
// server block (an object with engine_state). It returns the plain server block the job runs
// with, to be checked as any engine block is, and the overrides for the job's record. A value
// replaces the state's; in flags and env each key is merged alone and null removes a key.
func ResolveEngineServer(st *EngineState, server json.RawMessage) (json.RawMessage, json.RawMessage, error) {
	var over map[string]json.RawMessage
	if json.Unmarshal(server, &over) != nil || over == nil {
		return nil, nil, &ValidationError{Problems: []string{"server: an object with engine_state and the settings to change"}}
	}
	var problems []string
	for k := range over {
		if !contains(engineOverrideKeys, k) {
			problems = append(problems, "server."+safeKey(k)+": not with engine_state (the state fixes the engine; a job may change "+strings.Join(engineOverrideKeys[1:], ", ")+")")
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, nil, &ValidationError{Problems: problems}
	}
	delete(over, "engine_state")
	base, _ := json.Marshal(st.Server)
	var merged map[string]json.RawMessage
	_ = json.Unmarshal(base, &merged)
	delete(merged, "image_name")
	for _, k := range []string{"image_tag", "memory_gib", "models_dir", "worker"} {
		if v, ok := over[k]; ok {
			merged[k] = v
		}
	}
	for _, k := range []string{"flags", "env"} {
		v, ok := over[k]
		if !ok {
			continue
		}
		var add map[string]json.RawMessage
		if json.Unmarshal(v, &add) != nil || add == nil {
			problems = append(problems, "server."+k+": a map of "+strings.TrimSuffix(k, "s")+" to value")
			continue
		}
		cur := map[string]json.RawMessage{}
		if old, ok := merged[k]; ok {
			_ = json.Unmarshal(old, &cur)
		}
		for name, val := range add {
			if string(val) == "null" {
				delete(cur, name)
				continue
			}
			cur[name] = val
		}
		if len(cur) == 0 {
			delete(merged, k)
		} else {
			merged[k], _ = json.Marshal(cur)
		}
	}
	if v, ok := over["config"]; ok {
		var add map[string]any
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		if dec.Decode(&add) != nil || add == nil {
			problems = append(problems, "server.config: an object of settings")
		} else {
			cur := map[string]any{}
			if old, ok := merged["config"]; ok {
				d := json.NewDecoder(bytes.NewReader(old))
				d.UseNumber()
				_ = d.Decode(&cur)
			}
			if res := mergeConfigNull(cur, add); len(res) == 0 {
				delete(merged, "config")
			} else {
				merged["config"], _ = json.Marshal(res)
			}
		}
	}
	if len(problems) > 0 {
		return nil, nil, &ValidationError{Problems: problems}
	}
	out, _ := json.Marshal(merged)
	var ov json.RawMessage
	if len(over) > 0 {
		ov, _ = json.Marshal(over)
	}
	return out, ov, nil
}

// mergeConfigNull deep-merges add over cur for an engine state's override: objects merge key
// by key, a null removes the key, any other value replaces. Neither argument is changed.
func mergeConfigNull(cur, add map[string]any) map[string]any {
	out := MergeConfig(cur, nil)
	for k, v := range add {
		switch x := v.(type) {
		case nil:
			delete(out, k)
		case map[string]any:
			base, _ := out[k].(map[string]any)
			if sub := mergeConfigNull(base, x); len(sub) > 0 {
				out[k] = sub
			} else {
				delete(out, k)
			}
		default:
			out[k] = v
		}
	}
	return out
}
