package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strings"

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
	running func() *domain.Policy // the live policy; nil: the reloaded one is used whole (tests)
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
	if r.running != nil {
		if cur := r.running(); cur != nil {
			// only engines, tools, companions and expressions are live; every other policy
			// field feeds components built at start, so it keeps the running value
			merged := *cur
			merged.Engines, merged.Tools, merged.Companions, merged.Exprs = policy.Engines, policy.Tools, policy.Companions, policy.Exprs
			policy = &merged
		}
	}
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

// restartRequired names every top-level setting that differs between the running config and
// cfg and is not applied by a reload. The live parts (engines, tools, limits.companions and
// peers.accept_workers_from) are left out of the comparison.
func restartRequired(old, cfg *config.Config) []string {
	if old == nil {
		return nil
	}
	a, b := *old, *cfg
	for _, c := range []*config.Config{&a, &b} {
		c.Engines, c.Tools = nil, nil
		c.Limits.Companions = nil
		c.Peers.AcceptWorkersFrom = nil
	}
	var out []string
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	t := va.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() || reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			continue
		}
		name := strings.Split(f.Tag.Get("koanf"), ",")[0]
		if name == "" || name == "-" {
			name = strings.ToLower(f.Name)
		}
		out = append(out, name+" changed: restart the daemon to apply")
	}
	sort.Strings(out)
	return out
}
