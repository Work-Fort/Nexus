package domain

import (
	"errors"
	"strings"
	"testing"
)

func testFixtures() map[string]TrustedFixture {
	img := "img@sha256:" + strings.Repeat("a", 64)
	return map[string]TrustedFixture{
		"off": {Profile: FixtureProfileKataOffline, Image: img, Steps: []TrustedFixtureStep{
			{Tool: "make", Argv: []string{"make"}, Env: map[string]string{"A": "1"}, Inputs: []string{"src"}}}},
		"inf": {Profile: FixtureProfileKataInference, InferenceEndpoint: "main", Image: img, Steps: []TrustedFixtureStep{
			{Tool: "eval", Argv: []string{"eval", "--n", "1"}}}},
	}
}

func TestMatchTrustedFixtureRaw(t *testing.T) {
	fx := testFixtures()
	ok := map[string]string{
		"off": `{"isolation":{"profile":1},"steps":[{"tool":"make","args":["make"],"env":{"A":"1"},"inputs":["src"]}]}`,
		"inf": `{"isolation":{"profile":"ISOLATION_PROFILE_KATA_INFERENCE","inference_endpoint":"main"},"steps":[{"tool":"eval","args":["eval","--n","1"]}]}`,
	}
	for want, raw := range ok {
		if got, err := MatchTrustedFixtureRaw([]byte(raw), fx); err != nil || got != want {
			t.Errorf("%s: %q %v", want, got, err)
		}
	}
	for name, raw := range map[string]string{
		"altered argv":   `{"isolation":{"profile":1},"steps":[{"tool":"make","args":["make","-k"],"env":{"A":"1"},"inputs":["src"]}]}`,
		"altered env":    `{"isolation":{"profile":1},"steps":[{"tool":"make","args":["make"],"env":{"A":"2"},"inputs":["src"]}]}`,
		"altered inputs": `{"isolation":{"profile":1},"steps":[{"tool":"make","args":["make"],"env":{"A":"1"},"inputs":["/"]}]}`,
		"extra field":    `{"isolation":{"profile":1},"steps":[{"tool":"make","args":["make"],"env":{"A":"1"},"inputs":["src"],"workdir":"/"}]}`,
		"extra step":     `{"isolation":{"profile":1},"steps":[{"tool":"make","args":["make"],"env":{"A":"1"},"inputs":["src"]},{"tool":"make","args":["make"]}]}`,
		"wrong endpoint": `{"isolation":{"profile":2,"inference_endpoint":"other"},"steps":[{"tool":"eval","args":["eval","--n","1"]}]}`,
		"cross profile":  `{"isolation":{"profile":1},"steps":[{"tool":"eval","args":["eval","--n","1"]}]}`,
		"no isolation":   `{"steps":[{"tool":"make","args":["make"]}]}`,
		"no steps":       `{"isolation":{"profile":1}}`,
	} {
		if _, err := MatchTrustedFixtureRaw([]byte(raw), fx); !errors.Is(err, ErrFixtureMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMatchTrustedFixtureLaunch(t *testing.T) {
	fx := testFixtures()
	img := "img@sha256:" + strings.Repeat("a", 64)
	good := []FixtureLaunchStep{{Image: img, Argv: []string{"make"}, Profile: IsolationProfileKataOffline}}
	if _, err := MatchTrustedFixtureLaunch(good, fx); err != nil {
		t.Fatal(err)
	}
	bad := [][]FixtureLaunchStep{
		{{Image: img, Argv: []string{"make", "x"}, Profile: IsolationProfileKataOffline}},
		{{Image: "img@sha256:" + strings.Repeat("b", 64), Argv: []string{"make"}, Profile: IsolationProfileKataOffline}},
		{{Image: img, Argv: []string{"make"}, Profile: IsolationProfileKataInference, InferenceEndpoint: "main"}},
		append(good, good[0]),
		nil,
	}
	for i, b := range bad {
		if _, err := MatchTrustedFixtureLaunch(b, fx); !errors.Is(err, ErrFixtureMismatch) {
			t.Errorf("bad %d: %v", i, err)
		}
	}
}

func TestTrustedFixtureValidate(t *testing.T) {
	for name, f := range map[string]TrustedFixture{
		"mutable":       {Profile: FixtureProfileKataOffline, Image: "img:latest", Steps: []TrustedFixtureStep{{Tool: "t", Argv: []string{"a"}}}},
		"no steps":      {Profile: FixtureProfileKataOffline, Image: "img@sha256:" + strings.Repeat("a", 64)},
		"offline+ep":    {Profile: FixtureProfileKataOffline, InferenceEndpoint: "x", Image: "img@sha256:" + strings.Repeat("a", 64), Steps: []TrustedFixtureStep{{Tool: "t", Argv: []string{"a"}}}},
		"inference noe": {Profile: FixtureProfileKataInference, Image: "img@sha256:" + strings.Repeat("a", 64), Steps: []TrustedFixtureStep{{Tool: "t", Argv: []string{"a"}}}},
		"upper digest":  {Profile: FixtureProfileKataOffline, Image: "img@sha256:" + strings.Repeat("A", 64), Steps: []TrustedFixtureStep{{Tool: "t", Argv: []string{"a"}}}},
	} {
		if err := f.Validate(); err == nil {
			t.Errorf("%s: valid", name)
		}
	}
}
