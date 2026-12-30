// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
)

// Trusted fixture harness: a default-off, restricted mode in which only isolated jobs that match
// an operator-pinned, immutable execution template verbatim may be submitted, admitted or started.
// A fixture pins the complete workload (profile, inference endpoint, digest-pinned image and the
// exact ordered steps), never just the image.

// Isolation profile names used in configuration.
const (
	FixtureProfileKataOffline   = "kata_offline"
	FixtureProfileKataInference = "kata_inference"
)

// ErrFixtureMismatch: an isolated job's resolved workload matches no trusted fixture.
var ErrFixtureMismatch = errors.New("isolated job does not match a trusted fixture template")

// TrustedFixtureStep is one pinned step: the exact tool and argument list, and the exact optional
// image, environment, working directory and inputs. A field left empty must be absent from the job.
type TrustedFixtureStep struct {
	Name    string            `koanf:"name" json:"name,omitempty"`
	Tool    string            `koanf:"tool" json:"tool"`
	Argv    []string          `koanf:"argv" json:"argv"`
	Image   string            `koanf:"image" json:"image,omitempty"`
	Env     map[string]string `koanf:"env" json:"env,omitempty"`
	Workdir string            `koanf:"workdir" json:"workdir,omitempty"`
	Inputs  []string          `koanf:"inputs" json:"inputs,omitempty"`
}

// TrustedFixture is one immutable execution template.
type TrustedFixture struct {
	Name              string               `koanf:"-" json:"name"`
	Profile           string               `koanf:"profile" json:"profile"`
	InferenceEndpoint string               `koanf:"inference_endpoint" json:"inference_endpoint,omitempty"`
	Image             string               `koanf:"image" json:"image"`
	Steps             []TrustedFixtureStep `koanf:"steps" json:"steps"`
}

var pinnedImageRE = regexp.MustCompile(`^[^\s@]+@sha256:[0-9a-f]{64}$`)

// DigestPinnedImage reports whether ref is "<ref>@sha256:<64 lowercase hex>".
func DigestPinnedImage(ref string) bool { return pinnedImageRE.MatchString(ref) }

// ProfileNumber maps a configured profile name to the isolation profile enum.
func (f TrustedFixture) ProfileNumber() (int32, error) {
	switch f.Profile {
	case FixtureProfileKataOffline:
		return IsolationProfileKataOffline, nil
	case FixtureProfileKataInference:
		return IsolationProfileKataInference, nil
	}
	return 0, fmt.Errorf("profile %q: must be %s or %s", f.Profile, FixtureProfileKataOffline, FixtureProfileKataInference)
}

// Isolation is the exact isolation requirement the fixture admits.
func (f TrustedFixture) Isolation() (IsolationReq, error) {
	p, err := f.ProfileNumber()
	if err != nil {
		return IsolationReq{}, err
	}
	return IsolationReq{Profile: p, InferenceEndpoint: f.InferenceEndpoint}, nil
}

// Validate checks a fixture: a known profile with the endpoint rule, a digest-pinned image, and at
// least one step, each with a tool, a non-empty argv and (when set) a digest-pinned image.
func (f TrustedFixture) Validate() error {
	var probs []string
	if iso, err := f.Isolation(); err != nil {
		probs = append(probs, err.Error())
	} else if err := ValidateIsolationReq(iso); err != nil {
		probs = append(probs, err.Error())
	}
	if !DigestPinnedImage(f.Image) {
		probs = append(probs, "image: must be digest-pinned (<ref>@sha256:<64 hex>); mutable tags are refused")
	}
	if len(f.Steps) == 0 {
		probs = append(probs, "steps: at least one pinned step is required")
	}
	for i, st := range f.Steps {
		if st.Tool == "" {
			probs = append(probs, fmt.Sprintf("steps[%d].tool: required", i))
		}
		if len(st.Argv) == 0 {
			probs = append(probs, fmt.Sprintf("steps[%d].argv: a non-empty exact argument list is required", i))
		}
		if st.Image != "" && !DigestPinnedImage(st.Image) {
			probs = append(probs, fmt.Sprintf("steps[%d].image: must be digest-pinned", i))
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// wireStep is the exact raw-job step object a fixture step expects (field absent when unset).
func (st TrustedFixtureStep) wireStep() map[string]any {
	m := map[string]any{"tool": st.Tool, "args": toAnySlice(st.Argv)}
	if st.Name != "" {
		m["name"] = st.Name
	}
	if st.Image != "" {
		m["image"] = st.Image
	}
	if len(st.Env) > 0 {
		env := make(map[string]any, len(st.Env))
		for k, v := range st.Env {
			env[k] = v
		}
		m["env"] = env
	}
	if st.Workdir != "" {
		m["workdir"] = st.Workdir
	}
	if len(st.Inputs) > 0 {
		m["inputs"] = toAnySlice(st.Inputs)
	}
	return m
}

func toAnySlice(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// MatchTrustedFixtureRaw matches a raw isolated job (head submit or member admission) against the
// fixtures: its isolation must equal a fixture's exactly and its "steps" array must equal the
// fixture's ordered steps verbatim (no extra, missing or reordered step, no altered argument, no
// extra field). It returns the matching fixture's name.
func MatchTrustedFixtureRaw(raw []byte, fixtures map[string]TrustedFixture) (string, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", fmt.Errorf("%w: raw job is not a JSON object", ErrFixtureMismatch)
	}
	isoRaw, ok := doc["isolation"]
	if !ok {
		return "", fmt.Errorf("%w: no isolation", ErrFixtureMismatch)
	}
	iso, err := ParseIsolationReq(isoRaw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrFixtureMismatch, err)
	}
	var steps []any
	dec := json.NewDecoder(bytes.NewReader(doc["steps"]))
	if err := dec.Decode(&steps); err != nil {
		return "", fmt.Errorf("%w: steps is not a list", ErrFixtureMismatch)
	}
	for _, name := range slices.Sorted(maps.Keys(fixtures)) {
		f := fixtures[name]
		want, err := f.Isolation()
		if err != nil || want != iso || len(f.Steps) != len(steps) {
			continue
		}
		match := true
		for i, st := range f.Steps {
			if !reflect.DeepEqual(st.wireStep(), steps[i]) {
				match = false
				break
			}
		}
		if match {
			return name, nil
		}
	}
	return "", ErrFixtureMismatch
}

// FixtureLaunchStep is the resolved form of one step at launch (what the executor will start).
type FixtureLaunchStep struct {
	Name              string
	Image             string
	Argv              []string
	Profile           int32
	InferenceEndpoint string
}

// MatchTrustedFixtureLaunch matches the resolved launch plan (member start) against the fixtures:
// same isolation on every step, same number and order of steps, each step's image equal to the
// fixture step's image (or the fixture's image), each argv equal verbatim and, when the fixture
// step names itself, the same name.
func MatchTrustedFixtureLaunch(steps []FixtureLaunchStep, fixtures map[string]TrustedFixture) (string, error) {
	for _, name := range slices.Sorted(maps.Keys(fixtures)) {
		f := fixtures[name]
		iso, err := f.Isolation()
		if err != nil || len(f.Steps) != len(steps) {
			continue
		}
		match := true
		for i, st := range f.Steps {
			got := steps[i]
			img := st.Image
			if img == "" {
				img = f.Image
			}
			if got.Profile != iso.Profile || got.InferenceEndpoint != iso.InferenceEndpoint ||
				got.Image != img || !slices.Equal(got.Argv, st.Argv) || (st.Name != "" && got.Name != st.Name) {
				match = false
				break
			}
		}
		if match {
			return name, nil
		}
	}
	return "", ErrFixtureMismatch
}

// FixturesEnableProfile reports whether at least one fixture admits req (profile and endpoint).
func FixturesEnableProfile(fixtures map[string]TrustedFixture, req IsolationReq) bool {
	for _, f := range fixtures {
		if iso, err := f.Isolation(); err == nil && iso == req {
			return true
		}
	}
	return false
}
