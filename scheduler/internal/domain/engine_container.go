package domain

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// An engine's container is named and labelled by the queue, so that it can be found and
// removed whatever became of the unit that started it: stopping a transient unit ends the
// container CLI but not necessarily the container (its monitor process lives in a systemd
// scope of its own), and a container nobody removes goes on holding the machine's memory.

const (
	// DefaultContainerPrefix is the start of every container name the queue gives.
	DefaultContainerPrefix = "nexus-engine"
	// DefaultStopTimeoutS is how long a container gets to stop on SIGTERM before SIGKILL.
	DefaultStopTimeoutS = 30
	// LabelEngine and LabelJob are the labels every engine container carries.
	LabelEngine = "nexus.engine"
	LabelJob    = "nexus.job"
	// LabelInstance names the daemon that started the container (its machine name), so that
	// two daemons on one host (a rehearsal of a job on two machines) never take each other's
	// containers for strays. A container without it is owned by whichever daemon looks.
	LabelInstance = "nexus.instance"
)

// How an engine stopped, on the run record.
const (
	// StopClean: the unit's stop took the container with it, or none was left.
	StopClean = "clean"
	// StopStopped: the container outlived the unit and "podman stop" ended it.
	StopStopped = "stopped"
	// StopForced: it was still there after "podman stop" and "podman rm -f" removed it.
	StopForced = "forced"
	// StopFailed: a container could not be removed (the runner halted).
	StopFailed = "failed"
)

var (
	containerPrefixRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	containerNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	containerSanitize = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)
)

// ValidContainerPrefix reports whether s can start a container name.
func ValidContainerPrefix(s string) bool { return containerPrefixRE.MatchString(s) }

// ValidContainerName reports whether s is a container name the machine adapters accept.
func ValidContainerName(s string) bool { return containerNameRE.MatchString(s) }

// StopSeconds is the engine's stop timeout in seconds (the default where none is set).
func (e *EngineSettings) StopSeconds() int {
	if e == nil || e.StopTimeoutS < 1 {
		return DefaultStopTimeoutS
	}
	return e.StopTimeoutS
}

// Prefix is the start of the engine's container names (the default where none is set).
func (e *EngineSettings) Prefix() string {
	if e == nil || e.ContainerPrefix == "" {
		return DefaultContainerPrefix
	}
	return e.ContainerPrefix
}

// ContainerName is the name of the container a job's engine runs in: the prefix and the job's
// id with every character a container name does not take replaced by a dash, cut so that the
// whole stays short.
func (e *EngineSettings) ContainerName(jobID string) string {
	id := strings.Trim(containerSanitize.ReplaceAllString(jobID, "-"), "-.")
	if id == "" {
		id = "job"
	}
	if room := 62 - len(e.Prefix()); len(id) > room {
		id = strings.Trim(id[:room], "-.")
	}
	return e.Prefix() + "-" + id
}

// EngineContainer is a container on the machine, as "podman ps -a" shows it.
type EngineContainer struct {
	Name   string `json:"name"`
	Image  string `json:"image,omitempty"`
	Engine string `json:"engine,omitempty"` // the label nexus.engine
	Job    string `json:"job,omitempty"`    // the label nexus.job
	// Instance is the label nexus.instance: the daemon that started it.
	Instance string `json:"instance,omitempty"`
	Running  bool   `json:"running"`
}

// ContainerSweep is a container the queue removed because no job owned it.
type ContainerSweep struct {
	Container string    `json:"container"`
	Engine    string    `json:"engine,omitempty"`
	Job       string    `json:"job,omitempty"`
	How       string    `json:"how"` // StopStopped or StopForced
	At        time.Time `json:"at"`
}

// OwnsContainer reports whether the queue made the container: it carries the engine label or
// its name starts with a configured prefix.
func (p *Policy) OwnsContainer(c EngineContainer) bool {
	if c.Engine != "" {
		return true
	}
	for _, name := range p.EngineNames() {
		if strings.HasPrefix(c.Name, p.Engine(name).Prefix()+"-") {
			return true
		}
	}
	return false
}

// LooksLikeEngine reports whether a container the queue did not make runs the image of a
// configured engine: the queue reports it and leaves it alone.
func (p *Policy) LooksLikeEngine(c EngineContainer) bool {
	if p.OwnsContainer(c) {
		return false
	}
	repo := c.Image
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	for _, name := range p.EngineNames() {
		if repo == p.Engine(name).ImageName {
			return true
		}
	}
	return false
}

// SplitContainers divides what the machine lists into the containers the queue owns and the
// ones that only look like an engine's.
func (p *Policy) SplitContainers(all []EngineContainer) (owned, lookalike []EngineContainer) {
	for _, c := range all {
		switch {
		case p.OwnsContainer(c):
			owned = append(owned, c)
		case p.LooksLikeEngine(c):
			lookalike = append(lookalike, c)
		}
	}
	return owned, lookalike
}

// validateContainer checks the settings that name and stop the container.
func (e *EngineSettings) validateContainer() error {
	if e.ContainerPrefix != "" && !ValidContainerPrefix(e.ContainerPrefix) {
		return fmt.Errorf("container_prefix: lower case letters, digits and dashes, starting with a letter")
	}
	if e.StopTimeoutS != 0 && (e.StopTimeoutS < 1 || e.StopTimeoutS > 600) {
		return fmt.Errorf("stop_timeout_s: seconds from 1 to 600")
	}
	return nil
}

// WithInstanceLabel adds the label that names the daemon after the job label of an engine's
// "podman run" command line (see BuildEngineArgv). An empty instance leaves the line as it is.
func WithInstanceLabel(argv []string, instance string) []string {
	if instance == "" {
		return argv
	}
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "--label" && strings.HasPrefix(argv[i+1], LabelJob+"=") {
			out := append([]string{}, argv[:i+2]...)
			out = append(out, "--label", LabelInstance+"="+instance)
			return append(out, argv[i+2:]...)
		}
	}
	return argv
}
