// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"
)

// Labels are free key=value pairs a job or VM carries for its creator's own
// bookkeeping, and for webhook subscriptions and lists to select by. Nexus
// gives them no meaning; they are never used for authorization.
const (
	MaxLabels        = 32
	MaxLabelValueLen = 256
)

var (
	labelKeyRE  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,63}$`)
	labelCtrlRE = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// ValidLabelKey reports whether k is a valid label key: 1 to 63 characters of
// letters, digits, '.', '_', '/' and '-'.
func ValidLabelKey(k string) bool { return labelKeyRE.MatchString(k) }

// LabelProblems returns every problem with a set of labels, in key order.
func LabelProblems(labels map[string]string) []string {
	var errs []string
	if len(labels) > MaxLabels {
		errs = append(errs, fmt.Sprintf("labels: at most %d labels", MaxLabels))
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !ValidLabelKey(k) {
			shown := k
			if len(shown) > 70 {
				shown = shown[:70]
			}
			errs = append(errs, fmt.Sprintf("labels: key %q: 1 to 63 characters of letters, digits, '.', '_', '/' and '-'", labelCtrlRE.ReplaceAllString(shown, "?")))
			continue
		}
		if utf8.RuneCountInString(labels[k]) > MaxLabelValueLen {
			errs = append(errs, fmt.Sprintf("labels: the value of %s: at most %d characters", k, MaxLabelValueLen))
		}
	}
	return errs
}

// ValidateLabels checks a set of labels; the error wraps ErrValidation.
func ValidateLabels(labels map[string]string) error {
	if errs := LabelProblems(labels); len(errs) > 0 {
		return fmt.Errorf("%s: %w", errs[0], ErrValidation)
	}
	return nil
}
