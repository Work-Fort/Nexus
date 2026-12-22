// SPDX-License-Identifier: Apache-2.0

package awsfake

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

const logsJSON = "application/x-amz-json-1.1"

func logsError(w http.ResponseWriter, code, msg string) {
	writeJSON(w, logsJSON, http.StatusBadRequest, map[string]string{"__type": code, "message": msg})
}

func (s *Server) serveLogs(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "Logs_20140328.")
	if op != "GetLogEvents" {
		logsError(w, "UnknownOperationException", "unsupported operation "+op)
		return
	}
	var in struct {
		LogGroupName  string `json:"logGroupName"`
		LogStreamName string `json:"logStreamName"`
		NextToken     string `json:"nextToken"`
		StartFromHead *bool  `json:"startFromHead"`
		Limit         int    `json:"limit"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		logsError(w, "InvalidParameterException", err.Error())
		return
	}
	pos := 0
	if in.NextToken != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(in.NextToken, "f/"), "b/"))
		if err != nil || n < 0 {
			logsError(w, "InvalidParameterException", "bad nextToken")
			return
		}
		pos = n
	}
	limit := in.Limit
	if limit <= 0 {
		limit = s.opts.LogPageSize
	}
	s.mu.Lock()
	evs, ok := s.logs[in.LogStreamName]
	if !ok {
		s.mu.Unlock()
		logsError(w, "ResourceNotFoundException", "The specified log stream does not exist.")
		return
	}
	// Without a token and without startFromHead, AWS returns the newest
	// page; the adapter always reads from the head.
	if in.NextToken == "" && in.StartFromHead != nil && !*in.StartFromHead && len(evs) > limit {
		pos = len(evs) - limit
	}
	if pos > len(evs) {
		pos = len(evs)
	}
	end := pos + limit
	if end > len(evs) {
		end = len(evs)
	}
	out := make([]map[string]any, 0, end-pos)
	for _, e := range evs[pos:end] {
		out = append(out, map[string]any{"timestamp": e.ts, "ingestionTime": e.ts, "message": e.message})
	}
	s.mu.Unlock()
	// When nothing new is returned, nextForwardToken equals the token sent.
	writeJSON(w, logsJSON, http.StatusOK, map[string]any{
		"events":            out,
		"nextForwardToken":  "f/" + strconv.Itoa(end),
		"nextBackwardToken": "b/" + strconv.Itoa(pos),
	})
}
