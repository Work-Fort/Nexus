package service

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Engine containers (README, "Engines: the container"). The engine's unit starts "podman run"
// with a name and labels the queue chose. Stopping the unit ends the podman CLI but may leave
// the container running, so the queue does not take the unit's stop for the engine's stop: it
// stops the unit, then stops the container by name, then removes it by force, and verifies
// through the machine that no container of the queue's is left. The baseline server is never
// started while one is (the runner halts with engine_stop_failed instead).

const (
	keyHaltedDetail = "halted_detail"
	keyEngineSweeps = "engine_sweeps"
	// sweepsKept: how many removals the queue remembers; sweepsShown: for how long the queue
	// page shows them.
	sweepsKept  = 10
	sweepsShown = 24 * time.Hour
)

// fatalDetail is a fatal error with a word of detail for the operator.
func fatalDetail(code, detail string) error { return &domain.FatalError{Code: code, Detail: detail} }

// ownedContainers lists the containers the queue made, and reports (once per container name)
// the ones that only run an engine's image.
func (r *Runner) ownedContainers(work context.Context) ([]domain.EngineContainer, error) {
	all, err := r.mach.Containers(work)
	if err != nil {
		return nil, err
	}
	// two daemons on one host (the rehearsal of a job on two machines) each own only the
	// containers they started: one that names another daemon is neither owned nor reported
	mine := all[:0:0]
	for _, c := range all {
		if r.ownsLabels(c) {
			mine = append(mine, c)
		}
	}
	owned, look := r.cfg.Policy.SplitContainers(mine)
	for _, c := range look {
		if !r.lookalikeSeen[c.Name] {
			if r.lookalikeSeen == nil {
				r.lookalikeSeen = map[string]bool{}
			}
			r.lookalikeSeen[c.Name] = true
			r.log.Warn("a container runs an engine's image but the queue did not start it; it is left alone", "container", c.Name, "image", c.Image)
		}
	}
	return owned, nil
}

// containerGone reports whether no container of that name is listed.
func (r *Runner) containerGone(work context.Context, name string) (bool, error) {
	all, err := r.mach.Containers(work)
	if err != nil {
		return false, err
	}
	for _, c := range all {
		if c.Name == name {
			return false, nil
		}
	}
	return true, nil
}

// removeContainer takes one container away: stop it (SIGTERM, then SIGKILL after the engine's
// stop timeout), and if it is still listed remove it by force, and check. It returns how it
// went (StopStopped or StopForced), or a fatal engine_stop_failed that names the container.
func (r *Runner) removeContainer(work context.Context, c domain.EngineContainer) (string, error) {
	set := r.cfg.Policy.Engine(c.Engine)
	how := domain.StopStopped
	if c.Running {
		if err := r.mach.StopContainer(work, c.Name, set.StopSeconds()); err != nil {
			r.log.Warn("podman stop failed", "container", c.Name, "error", errText(err))
		}
		if gone, err := r.containerGone(work, c.Name); err != nil {
			return "", err
		} else if gone {
			return how, nil
		}
		how = domain.StopForced
	}
	if err := r.mach.RemoveContainer(work, c.Name); err != nil {
		r.log.Warn("podman rm -f failed", "container", c.Name, "error", errText(err))
	}
	gone, err := r.containerGone(work, c.Name)
	if err != nil {
		return "", err
	}
	if !gone {
		r.log.Error("the engine's container could not be removed", "container", c.Name)
		return "", fatalDetail(domain.CodeEngineStopFailed, "container "+c.Name+" could not be removed (podman stop and podman rm -f did not end it)")
	}
	return how, nil
}

// removeContainers removes every container of the queue's except keep (a container name to
// spare; empty: none). It returns the worst way a container of the job `owner` went, or ""
// when there was none; the containers of other jobs, or of none, are strays and are recorded
// as removals (log, notification, queue page).
func (r *Runner) removeContainers(work context.Context, owner, keep string) (string, error) {
	owned, err := r.ownedContainers(work)
	if err != nil {
		return "", err
	}
	var worst string
	for _, c := range owned {
		if c.Name == keep {
			continue
		}
		how, err := r.removeContainer(work, c)
		if err != nil {
			return worst, err
		}
		if owner != "" && c.Job == owner {
			r.log.Info("the engine's container outlived its unit and was removed", "container", c.Name, "how", how)
			if worst != domain.StopForced {
				worst = how
			}
			continue
		}
		r.recordSweep(work, c, how)
	}
	return worst, nil
}

// engineSweep removes the containers of the queue's that no job owns: those that are not
// keep (the container of the job a new daemon takes over).
func (r *Runner) engineSweep(work context.Context, keep string) error {
	if len(r.cfg.Policy.EngineNames()) == 0 {
		return nil
	}
	_, err := r.removeContainers(work, "", keep)
	return err
}

// engineContainersLeft is the check before the baseline server is called verified or
// started: a container of the queue's that exists is a fatal error.
func (r *Runner) engineContainersLeft(work context.Context) error {
	if len(r.cfg.Policy.EngineNames()) == 0 {
		return nil
	}
	owned, err := r.ownedContainers(work)
	if err != nil {
		return err
	}
	if len(owned) > 0 {
		return fatalDetail(domain.CodeEngineStopFailed, "container "+owned[0].Name+" still exists")
	}
	return nil
}

// recordSweep tells the operator a stray container was removed: a log line, a notification
// and an entry the queue page shows.
func (r *Runner) recordSweep(work context.Context, c domain.EngineContainer, how string) {
	sw := domain.ContainerSweep{Container: c.Name, Engine: c.Engine, Job: c.Job, How: how, At: time.Now().UTC()}
	r.log.Warn("a container nobody owned was removed", "container", c.Name, "engine", c.Engine, "job", c.Job, "how", how)
	list := loadSweeps(work, r.store)
	list = append(list, sw)
	if len(list) > sweepsKept {
		list = list[len(list)-sweepsKept:]
	}
	if b, err := json.Marshal(list); err == nil {
		_ = r.store.SetSetting(work, keyEngineSweeps, string(b))
	}
	r.notify(work, r.cfg.Policy.DefaultTopic, "removed a stray engine container "+c.Name, map[string]any{
		"container": c.Name, "engine": c.Engine, "job": c.Job, "how": how}, 4)
	r.changes.bump()
}

// loadSweeps reads the remembered removals.
func loadSweeps(ctx context.Context, store domain.Store) []domain.ContainerSweep {
	raw, ok, err := store.GetSetting(ctx, keyEngineSweeps)
	if err != nil || !ok {
		return nil
	}
	var list []domain.ContainerSweep
	if json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	return list
}

// recentSweeps are the removals the queue page shows: those of the last day, newest first.
func recentSweeps(ctx context.Context, store domain.Store) []domain.ContainerSweep {
	var out []domain.ContainerSweep
	list := loadSweeps(ctx, store)
	for i := len(list) - 1; i >= 0; i-- {
		if time.Since(list[i].At) < sweepsShown {
			out = append(out, list[i])
		}
	}
	return out
}

func haltDetailOf(err error) string {
	if f, ok := err.(*domain.FatalError); ok {
		return strings.TrimSpace(f.Detail)
	}
	return ""
}

// instance is the name this daemon labels its containers with: its machine name.
func (r *Runner) instance() string { return machinePartRE.ReplaceAllString(r.cfg.MachineName, "-") }

// ownsLabels says whether the labels of a container leave it to this daemon: one that names
// another instance never is; one with no instance label (an older version started it) is when
// the engine label names an engine of this configuration and machine.adopt_unlabeled allows it;
// one with no engine label either is judged by its name, as before.
func (r *Runner) ownsLabels(c domain.EngineContainer) bool {
	return ownsLabels(c, r.instance(), r.cfg.NoAdoptUnlabeled, r.cfg.Policy)
}

func ownsLabels(c domain.EngineContainer, instance string, noAdopt bool, p *domain.Policy) bool {
	switch {
	case c.Instance != "":
		return c.Instance == instance
	case noAdopt:
		return false
	case c.Engine != "":
		return p.Engine(c.Engine) != nil
	}
	return true
}
