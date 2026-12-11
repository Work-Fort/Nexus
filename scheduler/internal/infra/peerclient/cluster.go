package peerclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The head's calls to its cluster's members (README, "Cluster: a head and members").

var _ domain.ClusterPeers = (*Client)(nil)

// MemberClaims asks a member what the job doc would claim there and what room it has (with a
// nil doc, the room alone).
func (c *Client) MemberClaims(ctx context.Context, member string, doc []byte) (domain.ClaimsView, error) {
	var v domain.ClaimsView
	if doc == nil { // the room alone
		return v, c.clusterJSON(ctx, member, http.MethodGet, "/v1/claims", nil, &v)
	}
	err := c.clusterJSON(ctx, member, http.MethodPost, "/v1/claims", doc, &v)
	return v, err
}

// Admit asks a member to take a job now. A 409 is a *domain.AdmitRefusal.
func (c *Client) Admit(ctx context.Context, member string, req domain.AdmitRequest) (domain.Admitted, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return domain.Admitted{}, err
	}
	var a domain.Admitted
	err = c.clusterJSON(ctx, member, http.MethodPost, "/v1/cluster/placements", body, &a)
	var refusal *domain.PeerRefusal
	if errors.As(err, &refusal) && refusal.Status == http.StatusConflict {
		return a, &domain.AdmitRefusal{Reason: refusal.Message}
	}
	return a, err
}

// MemberJob reads a job of a member (ErrNotFound when it has none of that id).
func (c *Client) MemberJob(ctx context.Context, member, id string) (*domain.Job, error) {
	var j domain.Job
	if err := c.clusterJSON(ctx, member, http.MethodGet, "/v1/jobs/"+url.PathEscape(id), nil, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// Placed lists the jobs the head of that name placed on a member.
func (c *Client) Placed(ctx context.Context, member, head string) ([]domain.PlacedJob, error) {
	var out struct {
		Jobs []domain.PlacedJob `json:"jobs"`
	}
	err := c.clusterJSON(ctx, member, http.MethodGet, "/v1/cluster/placed?head="+url.QueryEscape(head), nil, &out)
	return out.Jobs, err
}

// CancelPlaced asks a member to cancel a job the head placed there.
func (c *Client) CancelPlaced(ctx context.Context, member, head, id string) error {
	return c.clusterJSON(ctx, member, http.MethodPost, "/v1/cluster/placed/"+url.PathEscape(id)+"/cancel?head="+url.QueryEscape(head), nil, nil)
}

// NodeSchedule reads a peer's live node scheduling state (taints, cordon, ephemeral) via /v1/node/status.
func (c *Client) NodeSchedule(ctx context.Context, peer string) (domain.NodeScheduleState, error) {
	var snap struct {
		Schedule domain.NodeScheduleState `json:"schedule"`
	}
	err := c.clusterJSON(ctx, peer, http.MethodGet, "/v1/node/status", nil, &snap)
	if snap.Schedule.Name == "" {
		snap.Schedule.Name = peer
	}
	return snap.Schedule, err
}

func (c *Client) clusterJSON(ctx context.Context, member, method, path string, body []byte, out any) error {
	b, code, err := c.do(ctx, member, method, path, body)
	if err != nil {
		return err
	}
	if err := verdict(b, code); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%w: the answer is not what the call returns", domain.ErrPeerUnreachable)
	}
	return nil
}
