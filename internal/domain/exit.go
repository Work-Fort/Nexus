// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Exit codes that do not say by themselves how the main process ended.
const (
	// ExitCodeUnknown is what containerd reports when it could not learn the
	// exit code. A process can also exit with it.
	ExitCodeUnknown = 255
	// ExitCodeKilled is 128+SIGKILL, what an OOM-killed process exits with.
	ExitCodeKilled = 137
)

// MaxExitDetail is the size limit of VM.ExitDetail in bytes.
const MaxExitDetail = 512

// ExitEvent is the exit of a container's main process.
type ExitEvent struct {
	ContainerID string
	ExitCode    uint32
	// OOMKilled is set when the OOM killer was seen at work in the container.
	// It may have killed another process than the main one.
	OOMKilled bool
	// RuntimeLost is set when the container's shim no longer answers for it.
	RuntimeLost bool
	// Detail says in a few words what the runtime found out, if anything.
	Detail string
}

// Reason returns the exit reason of ev; kata says that the VM is a Kata VM.
// Only codes 255 and 137 are ambiguous: any other code comes from the main
// process itself, whatever else happened in the VM.
func (ev ExitEvent) Reason(kata bool) string {
	switch {
	case ev.OOMKilled && (ev.ExitCode == ExitCodeUnknown || ev.ExitCode == ExitCodeKilled):
		return ExitReasonOOMKilled
	case ev.ExitCode == ExitCodeUnknown && (ev.RuntimeLost || kata):
		return ExitReasonRuntimeLost
	}
	return ExitReasonForCode(int(ev.ExitCode))
}

// CleanExitDetail makes s fit for VM.ExitDetail: valid UTF-8 on one line,
// without control characters, and at most MaxExitDetail bytes.
func CleanExitDetail(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= MaxExitDetail {
		return s
	}
	const ellipsis = "..."
	cut := MaxExitDetail - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut]) + ellipsis
}
