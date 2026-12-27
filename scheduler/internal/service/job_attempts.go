// SPDX-License-Identifier: Apache-2.0

package service

import "sync"

// jobAttempt is a job attempt prepared for remote devices other nodes own.
type jobAttempt struct {
	id       string
	activate func() bool
	end      func(reason string)
	// netns returns the attempt's own network namespace once it has bridges
	// to devices other nodes own ("" otherwise); nil: none.
	netns func() string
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
	return at.activate()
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
