package peerclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The destination's calls of a peer source (README, "Tiering"): what the peer serves, manifests,
// sums and the hold on a unit.

func (c *Client) tierJSON(ctx context.Context, peer, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	hc, limit := c.http, int64(8<<20)
	if path == "/v1/tier/sums" {
		hc, limit = c.long, 32<<20 // the peer reads the files: as long as the caller allows
	}
	b, code, err := c.doWith(hc, ctx, peer, method, path, body, limit)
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

// TierUnits lists what the peer serves.
func (c *Client) TierUnits(ctx context.Context, peer string) (domain.TierListing, error) {
	var l domain.TierListing
	err := c.tierJSON(ctx, peer, http.MethodGet, "/v1/tier/units", nil, &l)
	return l, err
}

// TierManifest reads a manifest from the peer.
func (c *Client) TierManifest(ctx context.Context, peer, root, model string) ([]byte, bool, error) {
	b, code, err := c.doWith(c.http, ctx, peer, http.MethodGet, "/v1/tier/manifest?root="+url.QueryEscape(root)+"&model="+url.QueryEscape(model), nil, 8<<20)
	if err != nil {
		return nil, false, err
	}
	if code == http.StatusNotFound {
		return nil, false, nil
	}
	if err := verdict(b, code); err != nil {
		return nil, false, err
	}
	return b, true, nil
}

// TierSums asks the peer to read files and answer their sums.
func (c *Client) TierSums(ctx context.Context, peer, root string, rels []string) ([]domain.TierSum, error) {
	var out struct {
		Sums []domain.TierSum `json:"sums"`
	}
	err := c.tierJSON(ctx, peer, http.MethodPost, "/v1/tier/sums", map[string]any{"root": root, "files": rels}, &out)
	return out.Sums, err
}

// TierHold asks the peer to keep a unit.
func (c *Client) TierHold(ctx context.Context, peer, root, unit string) (domain.TierHold, error) {
	var h domain.TierHold
	err := c.tierJSON(ctx, peer, http.MethodPost, "/v1/tier/holds", map[string]any{"root": root, "unit": unit}, &h)
	return h, err
}

// TierBeat renews a hold; domain.ErrNotFound when the peer no longer has it.
func (c *Client) TierBeat(ctx context.Context, peer, id string) error {
	return c.tierJSON(ctx, peer, http.MethodPost, "/v1/tier/holds/"+url.PathEscape(id)+"/heartbeat", map[string]any{}, nil)
}

// TierRelease ends a hold.
func (c *Client) TierRelease(ctx context.Context, peer, id string) error {
	return c.tierJSON(ctx, peer, http.MethodDelete, "/v1/tier/holds/"+url.PathEscape(id), nil, nil)
}

// TierIntake asks the peer to take a unit of this machine's fast root into its cold root.
func (c *Client) TierIntake(ctx context.Context, peer string, req domain.TierIntakeRequest) (domain.TierIntake, error) {
	var in domain.TierIntake
	err := c.tierJSON(ctx, peer, http.MethodPost, "/v1/tier/intakes", req, &in)
	return in, err
}

// TierIntakeStatus asks how an intake stands; domain.ErrNotFound when the peer no longer knows it.
func (c *Client) TierIntakeStatus(ctx context.Context, peer, id string) (domain.TierIntake, error) {
	var in domain.TierIntake
	err := c.tierJSON(ctx, peer, http.MethodGet, "/v1/tier/intakes/"+url.PathEscape(id), nil, &in)
	return in, err
}

// TierIntakeCancel ends an intake.
func (c *Client) TierIntakeCancel(ctx context.Context, peer, id string) error {
	return c.tierJSON(ctx, peer, http.MethodDelete, "/v1/tier/intakes/"+url.PathEscape(id), nil, nil)
}
