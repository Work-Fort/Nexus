// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Job labels: free key=value pairs a job carries for its submitter's own bookkeeping (and for
// webhook subscriptions and the job list to select by). Nexus gives them no meaning.
const (
	MaxJobLabels        = 32
	MaxJobLabelValueLen = 256
)

var jobLabelKeyRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,63}$`)

// ValidJobLabelKey reports whether k is a valid job label key: 1 to 63 characters of
// letters, digits, '.', '_', '/' and '-'.
func ValidJobLabelKey(k string) bool { return jobLabelKeyRE.MatchString(k) }

// ValidateJobLabels returns every problem with a set of job labels.
func ValidateJobLabels(labels map[string]string) []string {
	var errs []string
	if len(labels) > MaxJobLabels {
		errs = append(errs, fmt.Sprintf("labels: at most %d labels", MaxJobLabels))
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !ValidJobLabelKey(k) {
			errs = append(errs, fmt.Sprintf("labels: key %q: 1 to 63 characters of letters, digits, '.', '_', '/' and '-'", ctrlRE.ReplaceAllString(trunc(k, 70), "?")))
			continue
		}
		if utf8.RuneCountInString(labels[k]) > MaxJobLabelValueLen {
			errs = append(errs, fmt.Sprintf("labels: the value of %s: at most %d characters", k, MaxJobLabelValueLen))
		}
	}
	return errs
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// parseLabels reads a job document's labels object.
func parseLabels(v json.RawMessage, job *JobSpec) []string {
	var m map[string]string
	if err := json.Unmarshal(v, &m); err != nil {
		return []string{"labels: an object of label keys to string values"}
	}
	if errs := ValidateJobLabels(m); len(errs) > 0 {
		return errs
	}
	if len(m) > 0 {
		job.Labels = m
	}
	return nil
}

// LabelSelector selects jobs by one label: Key=Value, or only that Key exists (HasValue false).
type LabelSelector struct {
	Key      string `json:"key"`
	Value    string `json:"value,omitempty"`
	HasValue bool   `json:"has_value,omitempty"`
}

// String gives the selector back in its k or k=v form.
func (s LabelSelector) String() string {
	if s.HasValue {
		return s.Key + "=" + s.Value
	}
	return s.Key
}

// ParseLabelSelector reads "k=v" (the label k has the value v) or "k" (the job has the label k).
func ParseLabelSelector(s string) (LabelSelector, error) {
	k, v, has := strings.Cut(s, "=")
	if !ValidJobLabelKey(k) {
		return LabelSelector{}, &ValidationError{Problems: []string{fmt.Sprintf("label %q: k or k=v, where k is 1 to 63 characters of letters, digits, '.', '_', '/' and '-'", ctrlRE.ReplaceAllString(trunc(s, 70), "?"))}}
	}
	if has && utf8.RuneCountInString(v) > MaxJobLabelValueLen {
		return LabelSelector{}, &ValidationError{Problems: []string{fmt.Sprintf("label %s: the value is at most %d characters", k, MaxJobLabelValueLen)}}
	}
	return LabelSelector{Key: k, Value: v, HasValue: has}, nil
}

// ParseLabelSelectors reads a list of selectors; an empty string in it is skipped.
func ParseLabelSelectors(in []string) ([]LabelSelector, error) {
	var out []LabelSelector
	for _, s := range in {
		if s == "" {
			continue
		}
		sel, err := ParseLabelSelector(s)
		if err != nil {
			return nil, err
		}
		out = append(out, sel)
	}
	if len(out) > MaxJobLabels {
		return nil, &ValidationError{Problems: []string{fmt.Sprintf("label: at most %d selectors", MaxJobLabels)}}
	}
	return out, nil
}

// MatchLabels reports whether labels satisfy every selector (no selector matches everything).
func MatchLabels(labels map[string]string, sels []LabelSelector) bool {
	for _, s := range sels {
		v, ok := labels[s.Key]
		if !ok || (s.HasValue && v != s.Value) {
			return false
		}
	}
	return true
}
