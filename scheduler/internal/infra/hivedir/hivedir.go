// SPDX-License-Identifier: Apache-2.0

// Package hivedir reads Hive's team and principal directories (GET /v1/directory/teams and
// /v1/directory/principals) for the job read evaluator. Every Snapshot asks Hive again with
// If-None-Match: a 304 reuses the copy it validated, anything but 200 or 304 is an error, and
// an old copy is never answered without Hive confirming it.
package hivedir

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const maxBody = 16 << 20

// Directory is a domain.ProjectDirectory backed by Hive's HTTP API.
type Directory struct {
	BaseURL string // Hive's API root, without a trailing /v1
	HTTP    *http.Client

	mu         sync.Mutex
	teams      cached
	principals cached
}

type cached struct {
	etag string
	msg  proto.Message
}

var decode = protojson.UnmarshalOptions{DiscardUnknown: true}

// fetch revalidates c against path and returns the current message.
func (d *Directory) fetch(ctx context.Context, path string, c *cached, fresh func() proto.Message) (proto.Message, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(d.BaseURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.etag != "" && c.msg != nil {
		req.Header.Set("If-None-Match", c.etag)
	}
	client := d.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hive %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNotModified:
		if c.msg == nil {
			return nil, fmt.Errorf("hive %s: 304 without a copy", path)
		}
		return c.msg, nil
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("hive %s: status %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("hive %s: %w", path, err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("hive %s: answer too large", path)
	}
	m := fresh()
	if err := decode.Unmarshal(body, m); err != nil {
		return nil, fmt.Errorf("hive %s: %w", path, err)
	}
	c.etag, c.msg = resp.Header.Get("ETag"), m
	return m, nil
}

// Snapshot reads both directories fresh.
func (d *Directory) Snapshot(ctx context.Context) (*domain.DirectorySnapshot, error) {
	if d == nil || d.BaseURL == "" {
		return nil, domain.ErrDirectoryUnavailable
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tm, err := d.fetch(ctx, "/v1/directory/teams", &d.teams, func() proto.Message { return &hivev1.TeamDirectory{} })
	if err != nil {
		return nil, errors.Join(domain.ErrDirectoryUnavailable, err)
	}
	pm, err := d.fetch(ctx, "/v1/directory/principals", &d.principals, func() proto.Message { return &hivev1.PrincipalDirectory{} })
	if err != nil {
		return nil, errors.Join(domain.ErrDirectoryUnavailable, err)
	}
	return Build(tm.(*hivev1.TeamDirectory), pm.(*hivev1.PrincipalDirectory)), nil
}

// Build turns Hive's directories into a snapshot. An agent is active only with an explicit
// AGENT_ACCESS_STATE_ACTIVE; any other agent is unusable.
func Build(teams *hivev1.TeamDirectory, principals *hivev1.PrincipalDirectory) *domain.DirectorySnapshot {
	s := &domain.DirectorySnapshot{Projects: map[string]domain.DirectoryProject{}, Unusable: map[string]bool{}, ActiveAgents: map[string]bool{}}
	for _, t := range teams.GetTeams() {
		for _, p := range t.GetProjects() {
			if p.GetId() == "" {
				continue
			}
			s.Projects[p.GetId()] = domain.DirectoryProject{ID: p.GetId(), TeamID: t.GetId(), TeamSlug: t.GetSlug(),
				LeadAgentIDs: append([]string(nil), p.GetLeadAgentIds()...)}
		}
	}
	for _, p := range principals.GetPrincipals() {
		if p.GetKind() != "agent" || p.GetPrincipal() == "" {
			continue
		}
		if p.GetAgentAccessState() == hivev1.AgentAccessState_AGENT_ACCESS_STATE_ACTIVE {
			s.ActiveAgents[p.GetPrincipal()] = true
		} else {
			s.Unusable[p.GetPrincipal()] = true
		}
	}
	return s
}
