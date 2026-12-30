// SPDX-License-Identifier: Apache-2.0
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// ExecLimits returns the exec limits in force: the exec section, or the defaults where it is
// not set. The VM service reads them for every exec on any caller's behalf, so unlike
// GetConfigSection this needs no config access.
func (s *Service) ExecLimits(ctx context.Context) (rootdomain.ExecLimits, error) {
	raw, _, replicated, err := s.replicatedSection(domain.ConfigSectionExec)
	if !replicated {
		raw, _, err = s.store.GetConfigSection(ctx, domain.ConfigSectionExec)
	}
	if err != nil {
		return rootdomain.ExecLimits{}, err
	}
	return rootdomain.ParseExecLimits(raw)
}

// cleanExecSection validates an exec section about to be stored and fills in the limits it
// leaves out, so the stored section shows every limit. Unknown keys are refused: a
// misspelled limit must not silently keep its default.
func cleanExecSection(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var known struct { // the keys of rootdomain.ExecLimits, whose own decoding ignores others
		MaxInputBytes   json.RawMessage `json:"max_input_bytes"`
		MaxOutputBytes  json.RawMessage `json:"max_output_bytes"`
		MaxMessageBytes json.RawMessage `json:"max_message_bytes"`
	}
	if err := dec.Decode(&known); err != nil {
		return nil, fmt.Errorf("exec: %v: %w", err, rootdomain.ErrValidation)
	}
	limits, err := rootdomain.ParseExecLimits(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(limits)
}

// importReplicatedExec stores an imported exec section through Raft. done is false without
// consensus, when the section belongs in this node's store. The FSM has no delete, so an
// import that drops the section stores the defaults.
func (s *Service) importReplicatedExec(ctx context.Context, target json.RawMessage) (done bool, err error) {
	prev, found, replicated, err := s.replicatedSection(domain.ConfigSectionExec)
	if err != nil || !replicated {
		return replicated, err
	}
	if len(target) == 0 {
		if !found {
			return true, nil
		}
		if target, err = json.Marshal(rootdomain.DefaultExecLimits()); err != nil {
			return true, err
		}
	}
	if found && bytes.Equal(prev, target) {
		return true, nil
	}
	return true, s.proposeSection(ctx, domain.ConfigSectionExec, prev, found, target)
}
