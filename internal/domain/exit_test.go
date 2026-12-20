// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestExitEventReason(t *testing.T) {
	for _, tc := range []struct {
		ev   ExitEvent
		kata bool
		want string
	}{
		{ExitEvent{ExitCode: 0}, true, ExitReasonExited},
		{ExitEvent{ExitCode: 0, OOMKilled: true}, false, ExitReasonExited},
		{ExitEvent{ExitCode: 1, OOMKilled: true}, false, ExitReasonCrashed},
		{ExitEvent{ExitCode: 254}, true, ExitReasonCrashed},
		{ExitEvent{ExitCode: 137}, true, ExitReasonCrashed},
		{ExitEvent{ExitCode: 137, RuntimeLost: true}, false, ExitReasonCrashed},
		{ExitEvent{ExitCode: 137, OOMKilled: true}, false, ExitReasonOOMKilled},
		{ExitEvent{ExitCode: 255}, false, ExitReasonCrashed},
		{ExitEvent{ExitCode: 255}, true, ExitReasonRuntimeLost},
		{ExitEvent{ExitCode: 255, RuntimeLost: true}, false, ExitReasonRuntimeLost},
		{ExitEvent{ExitCode: 255, RuntimeLost: true, OOMKilled: true}, true, ExitReasonOOMKilled},
	} {
		if got := tc.ev.Reason(tc.kata); got != tc.want {
			t.Errorf("%+v kata=%v: %s, want %s", tc.ev, tc.kata, got, tc.want)
		}
	}
}

func TestCleanExitDetail(t *testing.T) {
	if got := CleanExitDetail(" a\r\n\tb\x1b[31m\x00\xff c "); got != "a b[31m c" {
		t.Errorf("got %q", got)
	}
	if s := strings.Repeat("x", MaxExitDetail); CleanExitDetail(s) != s {
		t.Error("detail at the limit was changed")
	}
	got := CleanExitDetail(strings.Repeat("é", MaxExitDetail))
	if len(got) > MaxExitDetail || len(got) < MaxExitDetail-4 || !utf8.ValidString(got) || !strings.HasSuffix(got, "é...") {
		t.Errorf("long detail: %d bytes, %q", len(got), got)
	}
}
