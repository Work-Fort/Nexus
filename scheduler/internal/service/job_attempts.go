// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"sync"
)

// jobAttempt is a job attempt prepared for remote devices other nodes own.
type jobAttempt struct {
	id       string
	activate func() bool
	end      func(reason string)
	// netns returns the attempt's own network namespace once it has bridges
	// to devices other nodes own ("" otherwise); nil: none.
	netns func() string
	// expired: the prepared reservation was gone when the job started
	// running, so its steps must not run.
	expired bool
}

// jobAttempts tracks prepared attempts by job id: the attempt is activated
// when the job starts running and ended (network and bridges torn down)
// when it reaches a terminal state, its store fails or its attach fails.
type jobAttempts struct {
	mu    sync.Mutex
	byJob map[string]jobAttempt
}

func (a *jobAttempts) put(jobID string, at jobAttempt) {
	if a == nil {
		return
	}
	a.mu.Lock()
	old, had := a.byJob[jobID]
	a.byJob[jobID] = at
	a.mu.Unlock()
	if had && old.id != at.id && old.end != nil {
		old.end("superseded by a newer attempt")
	}
}

// activate marks jobID's attempt started; false when none is prepared.
func (a *jobAttempts) activate(jobID string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	at, ok := a.byJob[jobID]
	a.mu.Unlock()
	if !ok || at.activate == nil {
		return false
	}
	if at.activate() {
		return true
	}
	// The reservation is gone (expired, fenced): fail closed, since its
	// steps would run against torn-down bridges. This is not gated on the
	// attempt's namespace: once the reservation expires the bridge host has
	// already dropped it, so the namespace reads "". Every attempt still
	// tracked here held bridges to another node, because attempts whose
	// devices all resolved locally are ended right after the attach.
	a.mu.Lock()
	if cur, still := a.byJob[jobID]; still && cur.id == at.id {
		cur.expired = true
		a.byJob[jobID] = cur
	}
	a.mu.Unlock()
	return false
}

// errAttemptExpired: the job attempt's prepared reservation ended before
// the job started running.
var errAttemptExpired = errors.New("remote devices: the job attempt's prepared reservation expired before the job started; its bridges are gone")

// failure reports why jobID's attempt must not run steps, or nil.
func (a *jobAttempts) failure(jobID string) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	at, ok := a.byJob[jobID]
	a.mu.Unlock()
	if ok && at.expired {
		return errAttemptExpired
	}
	return nil
}

// endAll ends every tracked attempt (the runner is stopping), so no
// network namespace or remote lease outlives it.
func (a *jobAttempts) endAll(reason string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	all := a.byJob
	a.byJob = map[string]jobAttempt{}
	a.mu.Unlock()
	for _, at := range all {
		if at.end != nil {
			at.end(reason)
		}
	}
}

// end ends jobID's attempt, if any. It is idempotent.
func (a *jobAttempts) end(jobID, reason string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	at, ok := a.byJob[jobID]
	delete(a.byJob, jobID)
	a.mu.Unlock()
	if ok && at.end != nil {
		at.end(reason)
	}
}

// netNS returns the network namespace jobID's attempt steps must join, or "".
func (a *jobAttempts) netNS(jobID string) string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	at, ok := a.byJob[jobID]
	a.mu.Unlock()
	if !ok || at.netns == nil {
		return ""
	}
	return at.netns()
}
