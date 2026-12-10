// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"fmt"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const defaultDTLTOBatchSize = 16

// DTLTOCommon describes shared compiler binary and flags emitted by LLVM's DTLTO distributor JSON.
type DTLTOCommon struct {
	File    string   `json:"file"`
	Args    []string `json:"args,omitempty"`
	Inputs  []string `json:"inputs,omitempty"`
	Outputs []string `json:"outputs,omitempty"`
}

// DTLTOJob describes one ThinLTO backend compilation unit in LLVM's distributor JSON.
type DTLTOJob struct {
	Args    []string `json:"args,omitempty"`
	Inputs  []string `json:"inputs,omitempty"`
	Outputs []string `json:"outputs,omitempty"`
}

// DTLTOJobFile represents the top-level JSON document passed to `--thinlto-distributor`.
type DTLTOJobFile struct {
	Common DTLTOCommon `json:"common"`
	Jobs   []DTLTOJob  `json:"jobs"`
}

// DTLTOTask is a fully resolved single backend codegen invocation ready for local or remote execution.
type DTLTOTask struct {
	Index   int      `json:"index"`
	File    string   `json:"file"`
	Args    []string `json:"args"`
	Inputs  []string `json:"inputs,omitempty"`
	Outputs []string `json:"outputs"`
}

// ParseDTLTOJobFile decodes and validates an LLVM DTLTO distributor JSON document.
func ParseDTLTOJobFile(data []byte) (*DTLTOJobFile, error) {
	var jf DTLTOJobFile
	if err := json.Unmarshal(data, &jf); err != nil {
		return nil, fmt.Errorf("parse dtlto jobs json: %w", rootdomain.ErrValidation)
	}
	if err := jf.Validate(); err != nil {
		return nil, err
	}
	return &jf, nil
}

// Validate verifies structural validity of the distributor JSON request.
func (f *DTLTOJobFile) Validate() error {
	if f == nil {
		return fmt.Errorf("dtlto job file is required: %w", rootdomain.ErrValidation)
	}
	if len(f.Jobs) > 0 && strings.TrimSpace(f.Common.File) == "" {
		return fmt.Errorf("dtlto common.file is required when jobs are present: %w", rootdomain.ErrValidation)
	}
	for i, j := range f.Jobs {
		if len(f.Common.Outputs)+len(j.Outputs) == 0 {
			return fmt.Errorf("dtlto job %d declares no outputs: %w", i, rootdomain.ErrValidation)
		}
	}
	return nil
}

// ResolveTasks flattens common + per-job args, inputs, and outputs into runnable compiler tasks.
func (f *DTLTOJobFile) ResolveTasks() ([]DTLTOTask, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	tasks := make([]DTLTOTask, 0, len(f.Jobs))
	for i, j := range f.Jobs {
		args := make([]string, 0, len(f.Common.Args)+len(j.Args))
		args = append(args, f.Common.Args...)
		args = append(args, j.Args...)

		inputs := make([]string, 0, len(f.Common.Inputs)+len(j.Inputs))
		inputs = append(inputs, f.Common.Inputs...)
		inputs = append(inputs, j.Inputs...)

		outputs := make([]string, 0, len(f.Common.Outputs)+len(j.Outputs))
		outputs = append(outputs, f.Common.Outputs...)
		outputs = append(outputs, j.Outputs...)

		tasks = append(tasks, DTLTOTask{
			Index:   i,
			File:    f.Common.File,
			Args:    args,
			Inputs:  inputs,
			Outputs: outputs,
		})
	}
	return tasks, nil
}

// BuildDTLTOJobGroup partitions resolved ThinLTO tasks into balanced batches mapped onto a JobGroupPlan.
func BuildDTLTOJobGroup(groupID, toolchainImage string, tasks []DTLTOTask, batchSize int) (*JobGroupPlan, [][]DTLTOTask, error) {
	if strings.TrimSpace(groupID) == "" {
		return nil, nil, fmt.Errorf("group_id is required: %w", rootdomain.ErrValidation)
	}
	if batchSize <= 0 {
		batchSize = defaultDTLTOBatchSize
	}

	var batches [][]DTLTOTask
	for start := 0; start < len(tasks); start += batchSize {
		end := start + batchSize
		if end > len(tasks) {
			end = len(tasks)
		}
		batch := make([]DTLTOTask, end-start)
		copy(batch, tasks[start:end])
		batches = append(batches, batch)
	}

	total := len(batches)
	plan := &JobGroupPlan{
		GroupID:        groupID,
		ToolchainImage: toolchainImage,
		Jobs:           make([]ExpandedJob, 0, total),
		ByID:           make(map[string]ExpandedJob, total),
	}
	for i := range batches {
		id := fmt.Sprintf("%s/dtlto-%04d", groupID, i)
		ej := ExpandedJob{
			ID:         id,
			GroupID:    groupID,
			TaskName:   "dtlto-codegen",
			ShardIndex: i + 1,
			ShardTotal: total,
			Nexus: MiseTaskNexusConfig{
				Shards: total,
			},
		}
		plan.Jobs = append(plan.Jobs, ej)
		plan.ByID[id] = ej
	}
	return plan, batches, nil
}
