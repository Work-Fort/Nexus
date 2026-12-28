// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"reflect"
	"testing"
)

func TestHealthCheckNormalize(t *testing.T) {
	http := func(port int, path string) *HTTPHealthCheck { return &HTTPHealthCheck{Port: port, Path: path} }
	in := &HealthCheck{HTTP: http(8080, "")}
	got, err := in.Normalize()
	want := &HealthCheck{HTTP: http(8080, "/"), IntervalSec: 30, TimeoutSec: 10, StartPeriodSec: 120,
		FailureThreshold: 5, TimeoutThresholdSec: 600, MaxRestarts: 3}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	if in.HTTP.Path != "" || in.IntervalSec != 0 {
		t.Fatal("Normalize changed its receiver")
	}
	if again, err := got.Normalize(); err != nil || !reflect.DeepEqual(again, got) {
		t.Fatalf("not idempotent: %+v, %v", again, err)
	}

	for name, tc := range map[string]struct {
		check HealthCheck
		ok    bool
	}{
		"command":                {HealthCheck{Command: []string{"true"}, FailureExitCodes: []int{1, 255}}, true},
		"query":                  {HealthCheck{HTTP: http(1, "/a?b=c")}, true},
		"neither form":           {HealthCheck{}, false},
		"both forms":             {HealthCheck{HTTP: http(1, "/"), Command: []string{"true"}}, false},
		"port 0":                 {HealthCheck{HTTP: http(0, "/")}, false},
		"port too high":          {HealthCheck{HTTP: http(65536, "/")}, false},
		"relative path":          {HealthCheck{HTTP: http(1, "livez")}, false},
		"url as path":            {HealthCheck{HTTP: http(1, "http://example.com/")}, false},
		"line break in path":     {HealthCheck{HTTP: http(1, "/\r\nX: y")}, false},
		"empty command":          {HealthCheck{Command: []string{""}}, false},
		"NUL in command":         {HealthCheck{Command: []string{"a\x00b"}}, false},
		"exit code 0":            {HealthCheck{Command: []string{"true"}, FailureExitCodes: []int{0}}, false},
		"exit codes for http":    {HealthCheck{HTTP: http(1, "/"), FailureExitCodes: []int{1}}, false},
		"negative interval":      {HealthCheck{HTTP: http(1, "/"), IntervalSec: -1}, false},
		"too many restarts":      {HealthCheck{HTTP: http(1, "/"), MaxRestarts: MaxRestartTries + 1}, false},
		"threshold like timeout": {HealthCheck{HTTP: http(1, "/"), TimeoutSec: 60, TimeoutThresholdSec: 60}, false},
	} {
		_, err := tc.check.Normalize()
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrValidation)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestHealthCheckNormalizeObserveOnly(t *testing.T) {
	in := &HealthCheck{HTTP: &HTTPHealthCheck{Port: 8080}, ObserveOnly: true}
	got, err := in.Normalize()
	want := &HealthCheck{HTTP: &HTTPHealthCheck{Port: 8080, Path: "/"}, IntervalSec: 30, TimeoutSec: 10, StartPeriodSec: 120,
		FailureThreshold: 5, TimeoutThresholdSec: 600, ObserveOnly: true}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("observe-only defaults = %+v, %v (max_restarts must stay 0)", got, err)
	}
	if again, err := got.Normalize(); err != nil || !reflect.DeepEqual(again, got) {
		t.Fatalf("not idempotent: %+v, %v", again, err)
	}
	for _, n := range []int{1, 3, -1, MaxRestartTries + 1} {
		c := &HealthCheck{Command: []string{"true"}, ObserveOnly: true, MaxRestarts: n}
		if _, err := c.Normalize(); !errors.Is(err, ErrValidation) {
			t.Errorf("observe_only with max_restarts %d: %v", n, err)
		}
	}
	// Without observe_only nothing changes.
	if got, err := (&HealthCheck{Command: []string{"true"}}).Normalize(); err != nil || got.MaxRestarts != DefaultHealthMaxRestarts || got.ObserveOnly {
		t.Fatalf("default = %+v, %v", got, err)
	}
	if _, err := (&HealthCheck{Command: []string{"true"}, MaxRestarts: -1}).Normalize(); !errors.Is(err, ErrValidation) {
		t.Fatalf("negative max_restarts = %v", err)
	}
}

func TestHealthCheckFailureExitCodes(t *testing.T) {
	byDefault, listed := &HealthCheck{}, &HealthCheck{FailureExitCodes: []int{2, 127}}
	for code, want := range map[int][2]bool{1: {true, false}, 2: {true, true}, 126: {false, false}, 127: {false, true}, 137: {true, false}} {
		if got := [2]bool{byDefault.IsFailureExitCode(code), listed.IsFailureExitCode(code)}; got != want {
			t.Errorf("exit code %d: %v, want %v", code, got, want)
		}
	}
}
