// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

// healthFlags are the flags that describe a health check.
type healthFlags struct {
	prefix                                         string
	http                                           string
	cmd                                            []string
	exitCodes                                      []int
	interval, timeout, startPeriod, timeoutsBefore time.Duration
	failures, maxRestarts                          int
	observeOnly                                    bool
}

func (f *healthFlags) register(cmd *cobra.Command, prefix string) {
	f.prefix = prefix
	fs := cmd.Flags()
	fs.StringVar(&f.http, prefix+"http", "", "Check with an HTTP GET to this port and path of the VM (e.g. 8080/livez)")
	fs.StringArrayVar(&f.cmd, prefix+"cmd", nil, "Check with this command in the VM; repeat for each argument")
	fs.IntSliceVar(&f.exitCodes, prefix+"failure-exit-codes", nil, "Exit codes of the command that count as failures (default: all except 126 and 127)")
	fs.DurationVar(&f.interval, prefix+"interval", 0, "Time between checks (default 30s)")
	fs.DurationVar(&f.timeout, prefix+"timeout", 0, "Time to wait for an answer (default 10s)")
	fs.DurationVar(&f.startPeriod, prefix+"start-period", 0, "Time after a start in which failures do not count (default 2m)")
	fs.IntVar(&f.failures, prefix+"failures", 0, "Failures, other than timeouts, before the VM is restarted (default 5)")
	fs.DurationVar(&f.timeoutsBefore, prefix+"timeout-threshold", 0, "Time with nothing but timeouts before the VM is restarted (default 10m)")
	fs.IntVar(&f.maxRestarts, prefix+"max-restarts", 0, "Restarts without recovering before giving up (default 3)")
	fs.BoolVar(&f.observeOnly, prefix+"observe-only", false, "Only report the VM's health; never restart it for its health")
}

// check returns the health check the flags describe, nil if none was given.
func (f *healthFlags) check(cmd *cobra.Command) (*client.HealthCheck, error) {
	given := false
	for _, name := range []string{"http", "cmd", "failure-exit-codes", "interval", "timeout", "start-period", "failures", "timeout-threshold", "max-restarts", "observe-only"} {
		given = given || cmd.Flags().Changed(f.prefix+name)
	}
	if !given {
		return nil, nil
	}
	if (f.http == "") == (len(f.cmd) == 0) {
		return nil, fmt.Errorf("a health check needs one of --%shttp and --%scmd", f.prefix, f.prefix)
	}
	c := &client.HealthCheck{Command: f.cmd, FailureExitCodes: f.exitCodes, FailureThreshold: f.failures, MaxRestarts: f.maxRestarts, ObserveOnly: f.observeOnly}
	if f.http != "" {
		port, path, _ := strings.Cut(f.http, "/")
		n, err := strconv.Atoi(port)
		if err != nil {
			return nil, fmt.Errorf("invalid --%shttp %q: want a port and path, e.g. 8080/livez", f.prefix, f.http)
		}
		c.HTTP = &client.HTTPHealthCheck{Port: n, Path: "/" + path}
	}
	for _, d := range []struct {
		name string
		from time.Duration
		to   *int
	}{
		{"interval", f.interval, &c.IntervalSec},
		{"timeout", f.timeout, &c.TimeoutSec},
		{"start-period", f.startPeriod, &c.StartPeriodSec},
		{"timeout-threshold", f.timeoutsBefore, &c.TimeoutThresholdSec},
	} {
		if d.from < 0 || d.from%time.Second != 0 {
			return nil, fmt.Errorf("invalid --%s%s %v: want whole seconds", f.prefix, d.name, d.from)
		}
		*d.to = int(d.from / time.Second)
	}
	return c, nil
}

func newHealthCheckCmd(rt *Runtime) *cobra.Command {
	var flags healthFlags
	var off bool
	cmd := &cobra.Command{
		Use:   "health-check <vm> (--http PORT/PATH | --cmd ARG... | --off)",
		Short: "Set or remove a VM's health check",
		Long: `Check a VM regularly and restart it, with its normal stop grace period, when it
keeps failing. This replaces the whole check: flags left out get their defaults.

--http sends a GET to the VM's own address; any 2xx status is healthy. --cmd runs
a command in the VM as its main process's user; exit code 0 is healthy. A
command that can't be run is reported but never restarts the VM.

A timeout may only mean that the VM is busy, so timeouts have a threshold of
their own. After --max-restarts restarts without recovering, the VM is left
running and "vm get" shows that Nexus gave up. Ten healthy minutes, an explicit
start, or setting the check again start over.

--observe-only only reports the VM's health, in "vm get" and in events: Nexus
never restarts the VM for it. It can't be combined with --max-restarts.`,
		Example: `  nexus vm health-check web --http 8080/livez
  nexus vm health-check db --cmd pg_isready --cmd=-q --interval 1m
  nexus vm health-check web --off`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			check, err := flags.check(cmd)
			if err != nil {
				return err
			}
			if (check == nil) != off {
				return fmt.Errorf("give either a check or --off")
			}
			vm, err := rt.client().UpdateHealthCheck(cmd.Context(), args[0], check)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(vm)
			}
			if off {
				fmt.Println("Health check removed")
				return nil
			}
			fmt.Printf("Health check set: %s\n", describeCheck(vm.HealthCheck))
			return nil
		},
	}
	flags.register(cmd, "")
	cmd.Flags().BoolVar(&off, "off", false, "Remove the health check")
	return cmd
}

func describeCheck(c *client.HealthCheck) string {
	if c == nil {
		return "none"
	}
	what := strings.Join(c.Command, " ")
	if c.HTTP != nil {
		what = fmt.Sprintf("GET :%d%s", c.HTTP.Port, c.HTTP.Path)
	}
	desc := fmt.Sprintf("%s every %v", what, time.Duration(c.IntervalSec)*time.Second)
	if c.ObserveOnly {
		desc += ", observe only"
	}
	return desc
}

func printHealth(w io.Writer, vm *client.VM) {
	if vm.HealthCheck == nil {
		return
	}
	fmt.Fprintf(w, "Health Check:\t%s\n", describeCheck(vm.HealthCheck))
	h := vm.Health
	if h == nil {
		return
	}
	state := h.State
	if state == "" {
		state = "-"
	}
	if h.GaveUp {
		state += " (gave up)"
	}
	fmt.Fprintf(w, "Health:\t%s\n", state)
	if !vm.HealthCheck.ObserveOnly {
		fmt.Fprintf(w, "Health Restarts:\t%d of %d\n", h.Restarts, vm.HealthCheck.MaxRestarts)
	}
	if h.LastFailure != "" {
		at := ""
		if h.LastFailureAt != nil {
			at = " at " + *h.LastFailureAt
		}
		fmt.Fprintf(w, "Last Failure:\t%s%s\n", h.LastFailure, at)
	}
	if h.LastError != "" {
		fmt.Fprintf(w, "Health Check Error:\t%s\n", h.LastError)
	}
}
