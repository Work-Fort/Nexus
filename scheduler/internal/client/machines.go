package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// All is the machine name that stands for every configured machine (read verbs only).
const All = "all"

var machineNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Machine is one daemon a client can talk to.
type Machine struct {
	Name string `yaml:"name" json:"name"`
	URL  string `yaml:"url" json:"url"`
	// Labels: what this machine is, for --selector; a fallback for a daemon that does not
	// answer. The daemon's own machine.labels win, key by key, when it does.
	Labels map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	// Head: this machine is the cluster head; jobs submitted without --machine go to it.
	Head bool `yaml:"head,omitempty" json:"head,omitempty"`
}

// Machines is the client's list of daemons: the file machines.yaml next to the configuration.
//
//	default: head
//	machines:
//	  - {name: head, url: "http://head:8377"}
//	  - {name: periph, url: "http://periph:8377"}
type Machines struct {
	Default  string    `yaml:"default" json:"default"`
	Machines []Machine `yaml:"machines" json:"machines"`
	// WriteTimeout: how long a write (submit, cancel, a setting) waits for the daemon's answer;
	// empty means 60 s. --timeout overrides it.
	WriteTimeout time.Duration `yaml:"write_timeout" json:"write_timeout,omitempty"`
}

// LoadMachines reads the file. A missing file is an empty list, not an error.
func LoadMachines(path string) (*Machines, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Machines{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("machines: %w", err)
	}
	var m Machines
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("machines: %s: %w", path, err)
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("machines: %s: %w", path, err)
	}
	return &m, nil
}

// MachinesPath is where the list lives, beside the configuration file.
func MachinesPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "machines.yaml")
}

// Validate checks names, addresses and the default.
func (m *Machines) Validate() error {
	seen := map[string]bool{}
	for i := range m.Machines {
		mc := &m.Machines[i]
		if !machineNameRE.MatchString(mc.Name) || mc.Name == All {
			return fmt.Errorf("machine name %q: lowercase letters, digits and -, up to 40 characters, and not %q", mc.Name, All)
		}
		if seen[mc.Name] {
			return fmt.Errorf("machine %q is listed twice", mc.Name)
		}
		seen[mc.Name] = true
		if err := labels.Set(mc.Labels).Validate(); err != nil {
			return fmt.Errorf("machine %q: %w", mc.Name, err)
		}
		mc.URL = strings.TrimRight(strings.TrimSpace(mc.URL), "/")
		if !strings.HasPrefix(mc.URL, "http://") && !strings.HasPrefix(mc.URL, "https://") {
			return fmt.Errorf("machine %q: url must start with http:// or https://", mc.Name)
		}
	}
	heads := 0
	for _, mc := range m.Machines {
		if mc.Head {
			heads++
		}
	}
	if heads > 1 {
		return errors.New("head: at most one machine is the cluster head")
	}
	if m.WriteTimeout < 0 {
		return fmt.Errorf("write_timeout: a duration such as 90s")
	}
	if m.Default != "" && !seen[m.Default] {
		return fmt.Errorf("default %q is not a listed machine", m.Default)
	}
	return nil
}

// Find returns the named machine.
func (m *Machines) Find(name string) (Machine, bool) {
	for _, mc := range m.Machines {
		if mc.Name == name {
			return mc, true
		}
	}
	return Machine{}, false
}

// DefaultMachine is the default machine; with no default named, the first one.
func (m *Machines) DefaultMachine() (Machine, bool) {
	if len(m.Machines) == 0 {
		return Machine{}, false
	}
	if m.Default != "" {
		return m.Find(m.Default)
	}
	return m.Machines[0], true
}

// Selection is what a client call was asked to talk to.
type Selection struct {
	URLFlag    string // --url
	MachineArg string // --machine
	EnvURL     string // NEXUS_SCHEDULER__URL
	ConfigURL  string // url of the daemon's configuration (a default of its own)
	// Submit: the verb queues a job (add, build): with no --url, --machine or NEXUS_SCHEDULER__URL it
	// goes to the cluster head, when the list marks one.
	Submit bool
}

// HeadMachine is the machine the list marks as the cluster head.
func (m *Machines) HeadMachine() (Machine, bool) {
	for _, mc := range m.Machines {
		if mc.Head {
			return mc, true
		}
	}
	return Machine{}, false
}

// Resolve picks one daemon. Order: --url, --machine, NEXUS_SCHEDULER__URL, the list's default, the
// configuration's url. "all" is not one daemon: see Fleet.
func (m *Machines) Resolve(s Selection) (Machine, error) {
	switch {
	case s.URLFlag != "":
		if s.MachineArg != "" {
			return Machine{}, errors.New("use --url or --machine, not both")
		}
		return Machine{URL: strings.TrimRight(s.URLFlag, "/")}, nil
	case s.MachineArg == All:
		return Machine{}, errors.New(`--machine all is for list, status, usage and resources only`)
	case s.MachineArg != "":
		mc, ok := m.Find(s.MachineArg)
		if !ok {
			return Machine{}, fmt.Errorf("no machine %q (known: %s)", s.MachineArg, m.names())
		}
		return mc, nil
	case s.EnvURL != "":
		return Machine{URL: strings.TrimRight(s.EnvURL, "/")}, nil
	}
	if h, ok := m.HeadMachine(); ok && s.Submit {
		return h, nil
	}
	if mc, ok := m.DefaultMachine(); ok {
		return mc, nil
	}
	return Machine{URL: strings.TrimRight(s.ConfigURL, "/")}, nil
}

// Fleet returns every machine for --machine all; with no list, the single daemon of the
// fallback resolution.
func (m *Machines) Fleet(s Selection) ([]Machine, error) {
	if s.URLFlag != "" {
		return nil, errors.New("--machine all and --url do not go together")
	}
	if len(m.Machines) == 0 {
		return nil, errors.New("--machine all needs a machines.yaml listing the machines (see nexus machines)")
	}
	return m.Machines, nil
}

func (m *Machines) names() string {
	n := make([]string, 0, len(m.Machines))
	for _, mc := range m.Machines {
		n = append(n, mc.Name)
	}
	if len(n) == 0 {
		return "none: machines.yaml is missing or empty"
	}
	return strings.Join(n, ", ")
}

// Result is one machine's answer to a fanned-out call.
type Result struct {
	Machine Machine
	Body    []byte
	Err     error
}

// FanOut runs the same GET against every machine in parallel. A machine that fails gives a
// Result with Err; the others still answer. Results keep the order of ms.
func FanOut(ctx context.Context, ms []Machine, path string, each time.Duration) []Result {
	return FanOutWithTransport(ctx, ms, path, each, nil)
}

// FanOutWithTransport runs FanOut using rt (or the default Transport when rt is nil).
func FanOutWithTransport(ctx context.Context, ms []Machine, path string, each time.Duration, rt http.RoundTripper) []Result {
	out := make([]Result, len(ms))
	var wg sync.WaitGroup
	for i, mc := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, each)
			defer cancel()
			b, err := NewWithTransport(mc.URL, rt).Do(cctx, "GET", path, nil)
			out[i] = Result{Machine: mc, Body: b, Err: err}
		}()
	}
	wg.Wait()
	return out
}

// Down is a short text for a failed machine: the reason on one line.
func Down(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}
