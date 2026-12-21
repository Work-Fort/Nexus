package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"sort"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/celexpr"
)

// ReloadResult summarizes a config reload.
type ReloadResult struct {
	Engines                int      `json:"engines"`
	Tools                  int      `json:"tools"`
	AcceptWorkersFrom      int      `json:"accept_workers_from"`
	RestartRequiredChanges []string `json:"restart_required_changes,omitempty"`
}

// reloader re-reads the config and swaps in the engines, tools and peers.accept_workers_from.
// A load, validation or allowlist error leaves everything as it was.
type reloader struct {
	path    string
	current *config.Config // the config the daemon runs on (for restart_required_changes)
	overlay func(ctx context.Context, cfg *config.Config) error
	apply   func(p *domain.Policy)
	accept  *domain.Allowlist
	log     *slog.Logger
}

func (r *reloader) reload(ctx context.Context) (ReloadResult, error) {
	var res ReloadResult
	cfg, err := config.Load(r.path)
	if err != nil {
		return res, err
	}
	if r.overlay != nil {
		if err := r.overlay(ctx, cfg); err != nil {
			return res, fmt.Errorf("load db config: %w", err)
		}
	}
	if err := cfg.Validate(r.path); err != nil {
		return res, err
	}
	exprs, err := celexpr.New(cfg.ExprLimits())
	if err != nil {
		return res, err
	}
	if err := cfg.CheckExpressions(exprs); err != nil {
		return res, err
	}
	policy := cfg.Policy()
	policy.Exprs = exprs
	list, err := domain.NewAllowlist(cfg.Peers.AcceptWorkersFrom, stdResolver{}, nil, func(name string, err error) {
		r.log.Warn("a name in peers.accept_workers_from did not resolve: a request from its address is refused", "name", name, "error", err)
	})
	if err != nil {
		return res, fmt.Errorf("peers.accept_workers_from: %w", err)
	}
	// nothing can fail from here: swap both
	r.apply(policy)
	r.accept.Replace(list)
	res = ReloadResult{Engines: len(policy.Engines), Tools: len(policy.Tools), AcceptWorkersFrom: len(cfg.Peers.AcceptWorkersFrom),
		RestartRequiredChanges: restartRequired(r.current, cfg)}
	r.log.Info("config reloaded", "engines", res.Engines, "tools", res.Tools, "accept_workers_from", res.AcceptWorkersFrom,
		"restart_required_changes", res.RestartRequiredChanges)
	return res, nil
}

// restartRequired names the settings that differ between the running config and cfg but only
// take effect at the next start.
func restartRequired(old, cfg *config.Config) []string {
	if old == nil {
		return nil
	}
	var out []string
	if !reflect.DeepEqual(old.Listen, cfg.Listen) {
		out = append(out, "listen changed: restart the daemon to apply")
	}
	if !reflect.DeepEqual(old.MTLSListen, cfg.MTLSListen) {
		out = append(out, "mtls_listen changed: restart the daemon to apply")
	}
	if old.DB != cfg.DB {
		out = append(out, "db changed: restart the daemon to apply")
	}
	if !jsonEqual(old.Cluster != nil && old.Cluster.Consensus != nil, cfg.Cluster != nil && cfg.Cluster.Consensus != nil) ||
		(old.Cluster != nil && cfg.Cluster != nil && !jsonEqual(old.Cluster.Consensus, cfg.Cluster.Consensus)) {
		out = append(out, "cluster.consensus changed: restart the daemon to apply")
	}
	sort.Strings(out)
	return out
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
