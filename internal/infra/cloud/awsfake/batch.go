// SPDX-License-Identifier: Apache-2.0

package awsfake

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const batchJSON = "application/json"

func batchError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("X-Amzn-ErrorType", code)
	writeJSON(w, batchJSON, status, map[string]string{"message": msg})
}

func (s *Server) serveBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		batchError(w, http.StatusMethodNotAllowed, "ClientException", "method not allowed")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	if len(body) == 0 {
		body = []byte("{}")
	}
	switch strings.ToLower(r.URL.Path) {
	case "/v1/submitjob":
		s.submitJob(w, body)
	case "/v1/describejobs":
		s.describeJobs(w, body)
	case "/v1/listjobs":
		s.listJobs(w, body)
	case "/v1/terminatejob":
		s.terminateJob(w, body)
	case "/v1/registerjobdefinition":
		s.registerJobDefinition(w, body)
	case "/v1/describejobdefinitions":
		s.describeJobDefinitions(w, body)
	case "/v1/deregisterjobdefinition":
		s.deregisterJobDefinition(w, body)
	case "/v1/describejobqueues":
		s.describeJobQueues(w, body)
	default:
		batchError(w, http.StatusNotFound, "ClientException", "unsupported operation "+r.URL.Path)
	}
}

type kv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (s *Server) submitJob(w http.ResponseWriter, body []byte) {
	var in struct {
		JobName            string            `json:"jobName"`
		JobQueue           string            `json:"jobQueue"`
		JobDefinition      string            `json:"jobDefinition"`
		Parameters         map[string]string `json:"parameters"`
		Tags               map[string]string `json:"tags"`
		ContainerOverrides struct {
			Command     []string `json:"command"`
			Environment []kv     `json:"environment"`
		} `json:"containerOverrides"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	if in.JobName == "" || in.JobQueue == "" || in.JobDefinition == "" {
		batchError(w, http.StatusBadRequest, "ClientException", "jobName, jobQueue and jobDefinition are required")
		return
	}
	s.mu.Lock()
	if q, ok := s.queues[lastSegment(in.JobQueue)]; ok && q.State != "ENABLED" {
		s.mu.Unlock()
		batchError(w, http.StatusBadRequest, "ClientException", "job queue is not enabled")
		return
	}
	s.seq++
	s.submissions++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", s.seq)
	j := &FakeJob{
		ID:         id,
		ARN:        s.arn("job", id),
		Name:       in.JobName,
		Queue:      in.JobQueue,
		Definition: in.JobDefinition,
		Status:     StateSubmitted,
		Command:    in.ContainerOverrides.Command,
		Tags:       in.Tags,
		Parameters: in.Parameters,
		CreatedAt:  s.now(),
		Request:    append(json.RawMessage(nil), body...),
	}
	if len(in.ContainerOverrides.Environment) > 0 {
		j.Environment = map[string]string{}
		for _, e := range in.ContainerOverrides.Environment {
			j.Environment[e.Name] = e.Value
		}
	}
	s.jobs[id] = j
	s.order = append(s.order, id)
	snap := j.clone()
	s.mu.Unlock()
	if s.opts.OnSubmit != nil {
		s.opts.OnSubmit(snap)
	}
	writeJSON(w, batchJSON, http.StatusOK, map[string]string{
		"jobArn": snap.ARN, "jobName": snap.Name, "jobId": snap.ID,
	})
}

func (s *Server) jobDetail(j *FakeJob) map[string]any {
	container := map[string]any{}
	if j.ExitCode != nil {
		container["exitCode"] = *j.ExitCode
	}
	if j.Reason != "" {
		container["reason"] = j.Reason
	}
	if j.LogStreamName != "" {
		container["logStreamName"] = j.LogStreamName
	}
	if len(j.Command) > 0 {
		container["command"] = j.Command
	}
	if len(j.Environment) > 0 {
		env := make([]kv, 0, len(j.Environment))
		for k, v := range j.Environment {
			env = append(env, kv{k, v})
		}
		container["environment"] = env
	}
	d := map[string]any{
		"jobArn":        j.ARN,
		"jobId":         j.ID,
		"jobName":       j.Name,
		"jobQueue":      j.Queue,
		"jobDefinition": j.Definition,
		"status":        j.Status,
		"createdAt":     j.CreatedAt,
		"container":     container,
	}
	if j.StatusReason != "" {
		d["statusReason"] = j.StatusReason
	}
	if j.StartedAt != 0 {
		d["startedAt"] = j.StartedAt
	}
	if j.StoppedAt != 0 {
		d["stoppedAt"] = j.StoppedAt
	}
	if len(j.Tags) > 0 {
		d["tags"] = j.Tags
	}
	if len(j.Parameters) > 0 {
		d["parameters"] = j.Parameters
	}
	return d
}

func (s *Server) describeJobs(w http.ResponseWriter, body []byte) {
	var in struct {
		Jobs []string `json:"jobs"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	s.mu.Lock()
	out := []map[string]any{}
	for _, ref := range in.Jobs {
		if j, ok := s.jobs[lastSegment(ref)]; ok {
			out = append(out, s.jobDetail(j))
		}
	}
	s.mu.Unlock()
	writeJSON(w, batchJSON, http.StatusOK, map[string]any{"jobs": out})
}

func (s *Server) listJobs(w http.ResponseWriter, body []byte) {
	var in struct {
		JobQueue  string `json:"jobQueue"`
		JobStatus string `json:"jobStatus"`
		Filters   []struct {
			Name   string   `json:"name"`
			Values []string `json:"values"`
		} `json:"filters"`
		MaxResults int    `json:"maxResults"`
		NextToken  string `json:"nextToken"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	var names []string
	for _, f := range in.Filters {
		if f.Name != "JOB_NAME" {
			batchError(w, http.StatusBadRequest, "ClientException", "unsupported filter "+f.Name)
			return
		}
		names = append(names, f.Values...)
	}
	status := in.JobStatus
	if status == "" && len(in.Filters) == 0 {
		status = StateRunning
	}
	start := 0
	if in.NextToken != "" {
		n, err := strconv.Atoi(in.NextToken)
		if err != nil || n < 0 {
			batchError(w, http.StatusBadRequest, "ClientException", "bad nextToken")
			return
		}
		start = n
	}
	s.mu.Lock()
	var matched []map[string]any
	for _, id := range s.order {
		j := s.jobs[id]
		if in.JobQueue != "" && lastSegment(j.Queue) != lastSegment(in.JobQueue) {
			continue
		}
		if len(in.Filters) == 0 && j.Status != status {
			continue
		}
		if len(names) > 0 && !matchName(names, j.Name) {
			continue
		}
		sum := map[string]any{
			"jobArn": j.ARN, "jobId": j.ID, "jobName": j.Name,
			"createdAt": j.CreatedAt, "status": j.Status,
			"jobDefinition": j.Definition,
		}
		if j.StatusReason != "" {
			sum["statusReason"] = j.StatusReason
		}
		if j.StartedAt != 0 {
			sum["startedAt"] = j.StartedAt
		}
		if j.StoppedAt != 0 {
			sum["stoppedAt"] = j.StoppedAt
		}
		c := map[string]any{}
		if j.ExitCode != nil {
			c["exitCode"] = *j.ExitCode
		}
		if j.Reason != "" {
			c["reason"] = j.Reason
		}
		sum["container"] = c
		matched = append(matched, sum)
	}
	s.mu.Unlock()
	out := map[string]any{}
	if start > len(matched) {
		start = len(matched)
	}
	page := matched[start:]
	if in.MaxResults > 0 && len(page) > in.MaxResults {
		page = page[:in.MaxResults]
		out["nextToken"] = strconv.Itoa(start + in.MaxResults)
	}
	if page == nil {
		page = []map[string]any{}
	}
	out["jobSummaryList"] = page
	writeJSON(w, batchJSON, http.StatusOK, out)
}

// matchName supports exact names and a trailing "*" prefix wildcard, as the
// JOB_NAME filter does.
func matchName(patterns []string, name string) bool {
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(name, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if p == name {
			return true
		}
	}
	return false
}

func (s *Server) terminateJob(w http.ResponseWriter, body []byte) {
	var in struct {
		JobID  string `json:"jobId"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	s.mu.Lock()
	j, ok := s.jobs[lastSegment(in.JobID)]
	if !ok {
		s.mu.Unlock()
		batchError(w, http.StatusBadRequest, "ClientException", "job not found")
		return
	}
	if j.Status != StateSucceeded && j.Status != StateFailed {
		j.Status = StateFailed
		j.StatusReason = in.Reason
		j.StoppedAt = s.now()
	}
	s.mu.Unlock()
	writeJSON(w, batchJSON, http.StatusOK, map[string]any{})
}

func (s *Server) registerJobDefinition(w http.ResponseWriter, body []byte) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	name, _ := raw["jobDefinitionName"].(string)
	if name == "" {
		batchError(w, http.StatusBadRequest, "ClientException", "jobDefinitionName is required")
		return
	}
	s.mu.Lock()
	rev := len(s.defs[name]) + 1
	s.defs[name] = append(s.defs[name], &jobDef{name: name, revision: rev, status: "ACTIVE", raw: raw})
	s.mu.Unlock()
	writeJSON(w, batchJSON, http.StatusOK, map[string]any{
		"jobDefinitionName": name,
		"jobDefinitionArn":  s.arn("job-definition", fmt.Sprintf("%s:%d", name, rev)),
		"revision":          rev,
	})
}

func (s *Server) defView(d *jobDef) map[string]any {
	v := map[string]any{}
	for k, val := range d.raw {
		v[k] = val
	}
	v["jobDefinitionName"] = d.name
	v["jobDefinitionArn"] = s.arn("job-definition", fmt.Sprintf("%s:%d", d.name, d.revision))
	v["revision"] = d.revision
	v["status"] = d.status
	return v
}

// lookupDef resolves "name:rev" or an ARN. Callers hold s.mu.
func (s *Server) lookupDef(ref string) *jobDef {
	ref = lastSegment(ref)
	name, revStr, ok := strings.Cut(ref, ":")
	if !ok {
		return nil
	}
	rev, err := strconv.Atoi(revStr)
	if err != nil || rev < 1 || rev > len(s.defs[name]) {
		return nil
	}
	return s.defs[name][rev-1]
}

func (s *Server) describeJobDefinitions(w http.ResponseWriter, body []byte) {
	var in struct {
		JobDefinitionName string   `json:"jobDefinitionName"`
		JobDefinitions    []string `json:"jobDefinitions"`
		Status            string   `json:"status"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	s.mu.Lock()
	var cands []*jobDef
	switch {
	case len(in.JobDefinitions) > 0:
		for _, ref := range in.JobDefinitions {
			if d := s.lookupDef(ref); d != nil {
				cands = append(cands, d)
			}
		}
	case in.JobDefinitionName != "":
		cands = append(cands, s.defs[in.JobDefinitionName]...)
	default:
		for _, ds := range s.defs {
			cands = append(cands, ds...)
		}
	}
	out := []map[string]any{}
	for _, d := range cands {
		if in.Status != "" && d.status != in.Status {
			continue
		}
		out = append(out, s.defView(d))
	}
	s.mu.Unlock()
	writeJSON(w, batchJSON, http.StatusOK, map[string]any{"jobDefinitions": out})
}

func (s *Server) deregisterJobDefinition(w http.ResponseWriter, body []byte) {
	var in struct {
		JobDefinition string `json:"jobDefinition"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	s.mu.Lock()
	d := s.lookupDef(in.JobDefinition)
	if d != nil {
		d.status = "INACTIVE"
	}
	s.mu.Unlock()
	if d == nil {
		batchError(w, http.StatusBadRequest, "ClientException", "job definition not found")
		return
	}
	writeJSON(w, batchJSON, http.StatusOK, map[string]any{})
}

func (s *Server) describeJobQueues(w http.ResponseWriter, body []byte) {
	var in struct {
		JobQueues []string `json:"jobQueues"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		batchError(w, http.StatusBadRequest, "ClientException", err.Error())
		return
	}
	s.mu.Lock()
	var qs []Queue
	if len(in.JobQueues) == 0 {
		for _, q := range s.queues {
			qs = append(qs, q)
		}
	} else {
		for _, ref := range in.JobQueues {
			if q, ok := s.queues[lastSegment(ref)]; ok {
				qs = append(qs, q)
			}
		}
	}
	s.mu.Unlock()
	out := []map[string]any{}
	for _, q := range qs {
		acts := []map[string]any{}
		for _, a := range q.TimeLimitActions {
			acts = append(acts, map[string]any{
				"reason": a.Reason, "state": a.State,
				"maxTimeSeconds": a.MaxTimeSeconds, "action": a.Action,
			})
		}
		out = append(out, map[string]any{
			"jobQueueName":             q.Name,
			"jobQueueArn":              s.arn("job-queue", q.Name),
			"state":                    q.State,
			"status":                   q.Status,
			"priority":                 1,
			"computeEnvironmentOrder":  []any{},
			"jobStateTimeLimitActions": acts,
		})
	}
	writeJSON(w, batchJSON, http.StatusOK, map[string]any{"jobQueues": out})
}

// lastSegment strips an ARN prefix ("arn:...:job/<id>" -> "<id>").
func lastSegment(ref string) string {
	if strings.HasPrefix(ref, "arn:") {
		if i := strings.LastIndex(ref, "/"); i >= 0 {
			return ref[i+1:]
		}
	}
	return ref
}
