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
		if st.Name != "" && !ValidSandboxGeneration(st.Name) {
			probs = append(probs, fmt.Sprintf("steps[%d].name: must be lowercase letters, digits and dashes", i))
		}
		// The isolated executor starts a step with a fixed clean environment, in "/" and with no
		// host input. A pin it cannot honor is refused rather than silently dropped at launch.
		if len(st.Env) > 0 || st.Workdir != "" || len(st.Inputs) > 0 {
			probs = append(probs, fmt.Sprintf("steps[%d]: env, workdir and inputs are not supported by the isolated executor", i))
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// wireStep is the exact raw-job step object a fixture step expects (field absent when unset).
// name and image are not part of it: see matchRawStep.
func (st TrustedFixtureStep) wireStep() map[string]any {
	m := map[string]any{"tool": st.Tool, "args": toAnySlice(st.Argv)}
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

// matchRawStep reports whether raw-job step got is step i of f verbatim. A job may leave out the
// step's name and image (they resolve to the fixture's own); one it does carry must be equal.
func (f TrustedFixture) matchRawStep(i int, got any) bool {
	m, ok := got.(map[string]any)
	if !ok {
		return false
	}
	want := f.Steps[i].wireStep()
	for k, v := range map[string]string{"name": f.stepName(i), "image": f.stepImage(i)} {
		if _, ok := m[k]; ok {
			want[k] = v
		}
	}
	return reflect.DeepEqual(want, m)
}

func (f TrustedFixture) stepImage(i int) string {
	if img := f.Steps[i].Image; img != "" {
		return img
	}
	return f.Image
}

func (f TrustedFixture) stepName(i int) string {
	if n := f.Steps[i].Name; n != "" {
		return n
	}
	return fmt.Sprintf("step-%d", i+1)
}

// LaunchSteps is the fixture's resolved launch plan: the only thing a member ever starts.
func (f TrustedFixture) LaunchSteps() ([]FixtureLaunchStep, error) {
	iso, err := f.Isolation()
	if err != nil {
		return nil, err
	}
	out := make([]FixtureLaunchStep, len(f.Steps))
	for i, st := range f.Steps {
		out[i] = FixtureLaunchStep{Name: f.stepName(i), Image: f.stepImage(i), Argv: slices.Clone(st.Argv),
			Profile: iso.Profile, InferenceEndpoint: iso.InferenceEndpoint}
	}
	return out, nil
}

// AmbiguousFixtures names two fixtures a job could not tell apart (same isolation, tools and
// arguments, whatever their images and step names), or returns "", "".
func AmbiguousFixtures(fixtures map[string]TrustedFixture) (string, string) {
	names := slices.Sorted(maps.Keys(fixtures))
	for i, a := range names {
		for _, b := range names[i+1:] {
			fa, fb := fixtures[a], fixtures[b]
			if fa.Profile == fb.Profile && fa.InferenceEndpoint == fb.InferenceEndpoint &&
				slices.EqualFunc(fa.Steps, fb.Steps, func(x, y TrustedFixtureStep) bool {
					return reflect.DeepEqual(x.wireStep(), y.wireStep())
				}) {
				return a, b
			}
		}
	}
	return "", ""
}

func toAnySlice(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// fixtureRawKeys are the only top-level keys a fixture job may carry: the pinned workload and
// inert bookkeeping. Everything else an isolated job may otherwise name (guards, start_after,
// capabilities, tolerations, output_sink, ...) changes how it runs, so it is not verbatim.
var fixtureRawKeys = map[string]bool{"id": true, "isolation": true, "steps": true, "network": true,
	"owner": true, "labels": true, "notes": true}

// MatchTrustedFixtureRaw matches a raw isolated job (head submit or member admission) against the
// fixtures: its isolation must equal a fixture's exactly and its "steps" array must equal the
// fixture's ordered steps verbatim (no extra, missing or reordered step, no altered argument, no
// extra field). It returns the matching fixture's name.
func MatchTrustedFixtureRaw(raw []byte, fixtures map[string]TrustedFixture) (string, error) {
	if err := CheckUniqueJSONKeys(raw); err != nil {
		return "", fmt.Errorf("%w: %v", ErrFixtureMismatch, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", fmt.Errorf("%w: raw job is not a JSON object", ErrFixtureMismatch)
	}
	for _, k := range slices.Sorted(maps.Keys(doc)) {
		if !fixtureRawKeys[k] {
			return "", fmt.Errorf("%w: %s is not part of a fixture job", ErrFixtureMismatch, k)
		}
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
		for i := range f.Steps {
			if !f.matchRawStep(i, steps[i]) {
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
			if got.Profile != iso.Profile || got.InferenceEndpoint != iso.InferenceEndpoint ||
				got.Image != f.stepImage(i) || !slices.Equal(got.Argv, st.Argv) || (st.Name != "" && got.Name != st.Name) {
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
