package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// A NamedState is a managed configuration of the model server for the time the queue runs
// no experiment: what the machine serves then. It is a row in the database and nothing
// else: no state, name or limit exists in the program. A state is not a job. It has no
// steps, no duration and no end; once installed it stays until a job takes the machine or
// someone installs another.
type NamedState struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Server      ServerSpec `json:"server"` // the same edits a job's "server" block allows, applied to the baseline unit
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	// Seed is the content hash of the seed this state came from, while the state is still
	// as the seed made it. A change through the API clears it.
	Seed string `json:"seed,omitempty"`
}

// StateChange is one line of the log of what the machine was switched to outside the queue.
type StateChange struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`           // installed, failed, baseline, job, default, created, changed, removed, queued
	From string    `json:"from,omitempty"` // a state's name; empty for the baseline unit or a job's variant
	To   string    `json:"to,omitempty"`
	By   string    `json:"by,omitempty"`   // who asked, as given by the caller; "queue" for the runner itself
	Job  string    `json:"job,omitempty"`  // the job that took the machine
	Code string    `json:"code,omitempty"` // why a state could not be installed
}

// The kinds of state change.
const (
	ChangeInstalled = "installed" // the state was installed and verified
	ChangeFailed    = "failed"    // the state could not be installed
	ChangeBaseline  = "baseline"  // the baseline unit was put back
	ChangeJob       = "job"       // a job took the machine from the state
	ChangeDefault   = "default"   // the default was set (To) or cleared
	ChangeCreated   = "created"
	ChangeChanged   = "changed"
	ChangeRemoved   = "removed"
	ChangeQueued    = "queued" // to be installed when the queue next empties
)

// StateStore keeps the states, the log of changes and the record of applied seeds.
type StateStore interface {
	// PutState creates or replaces a state; it reports whether it was created.
	PutState(ctx context.Context, s *NamedState) (bool, error)
	GetState(ctx context.Context, name string) (*NamedState, error)
	// ListStates returns one page in name order and the total number.
	ListStates(ctx context.Context, limit, offset int) ([]*NamedState, int, error)
	DeleteState(ctx context.Context, name string) error
	AddStateChange(ctx context.Context, c StateChange) error
	// ListStateChanges returns the newest changes first.
	ListStateChanges(ctx context.Context, limit int) ([]StateChange, error)
	// AppliedSeed returns the content hash of the seed last applied under a name.
	AppliedSeed(ctx context.Context, name string) (string, bool, error)
	MarkSeed(ctx context.Context, name, hash string) error
}

// ValidStateName reports whether s can name a state: the rule for job ids.
func ValidStateName(s string) bool { return ValidID(s) }

// MaxStateDescription is the longest description, in bytes.
const MaxStateDescription = 200

func validDescription(s string) bool {
	if len(s) > MaxStateDescription {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// ParseStateDoc reads {"description": ..., "server": ...}. The server block is checked by
// the rules of a job's server block, with the same policy.
func ParseStateDoc(raw []byte, p *Policy) (string, ServerSpec, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", ServerSpec{}, &ValidationError{What: "state", Problems: []string{"a state is a JSON object with description and server"}}
	}
	var problems []string
	for k := range doc {
		if k != "description" && k != "server" && k != "name" {
			problems = append(problems, "unknown field "+safeKey(k)+": a state has name, description and server")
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
		server, more = parseServer(rawServer, p)
		if server.Stopped {
			more = append(more, `server: a state serves; "stopped" is for jobs`)
		}
		if server.Engine != "" {
			more = append(more, "server: a state keeps the settings of the gufo server; an engine's settings are kept by an engine state: use the engine-state command (nexus engine-state set NAME FILE)")
		}
		if server.Any {
			more = append(more, `server: a state serves; "any" is for background jobs`)
		}
		for _, msg := range more {
			// the rules are a job's; the words are a state's
			problems = append(problems, strings.NewReplacer("by a job", "by a state", "a job never supplies", "a state never supplies").Replace(msg))
		}
	} else {
		problems = append(problems, `server: "baseline", or an object with image_tag, flags, volumes, service, companions and environment`)
	}
	if len(problems) > 0 {
		return "", ServerSpec{}, &ValidationError{What: "state", Problems: problems}
	}
	return desc, server, nil
}

func safeKey(k string) string {
	if ValidID(k) {
		return k
	}
	return "(not an id)"
}

// SeedState is one state of a seed document.
type SeedState struct {
	Name        string
	Description string
	Server      ServerSpec
}

// Hash identifies a seed's content.
func (s SeedState) Hash() string {
	b, _ := json.Marshal(map[string]any{"description": s.Description, "server": s.Server})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ParseSeed reads a seed document: {"states": [{"name", "description", "server"}], "default": NAME}.
// def is nil when the document names no default.
func ParseSeed(raw []byte, p *Policy) (states []SeedState, def *string, err error) {
	var doc struct {
		States  []json.RawMessage `json:"states"`
		Default *string           `json:"default"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, &ValidationError{What: "state", Problems: []string{"a seed is a JSON or YAML object with states (a list) and, optionally, default"}}
	}
	var problems []string
	seen := map[string]bool{}
	for i, rawState := range doc.States {
		var head struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(rawState, &head) != nil || !ValidStateName(head.Name) {
			problems = append(problems, fmt.Sprintf("states[%d]: name: letters, digits, dot, dash and underscore, at most 48", i))
			continue
		}
		if seen[head.Name] {
			problems = append(problems, fmt.Sprintf("states[%d]: the name %s is used twice", i, head.Name))
			continue
		}
		seen[head.Name] = true
		desc, server, err := ParseStateDoc(rawState, p)
		if err != nil {
			if v, ok := err.(*ValidationError); ok { //nolint:errorlint // ParseStateDoc returns this type itself
				for _, msg := range v.Problems {
					problems = append(problems, fmt.Sprintf("states[%d] (%s): %s", i, head.Name, msg))
				}
			}
			continue
		}
		states = append(states, SeedState{Name: head.Name, Description: desc, Server: server})
	}
	if doc.Default != nil && *doc.Default != "" && !seen[*doc.Default] && !ValidStateName(*doc.Default) {
		problems = append(problems, "default: the name of a state")
	}
	if len(problems) > 0 {
		return nil, nil, &ValidationError{What: "state", Problems: problems}
	}
	return states, doc.Default, nil
}

// RefusedError is a request that is understood and not carried out. Reason is fixed text
// written here, never text from a caller.
type RefusedError struct {
	Reason string
}

func (e *RefusedError) Error() string { return e.Reason }

// ForbiddenError is a request that the caller has no permission for. Reason says why.
type ForbiddenError struct {
	Reason string
}

func (e *ForbiddenError) Error() string { return e.Reason }

// Refused returns a RefusedError.
func Refused(reason string) error { return &RefusedError{Reason: reason} }
