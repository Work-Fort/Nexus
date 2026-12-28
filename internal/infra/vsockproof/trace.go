// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// TraceEvent is one namespace- or vsock-relevant syscall from an
// `strace -f -e trace=open,openat,openat2,socket,setns,unshare,clone,clone3` log.
type TraceEvent struct {
	PID     int    `json:"pid"`
	Syscall string `json:"syscall"`
	Args    string `json:"args"`
	Result  string `json:"result"`
}

// TraceVerdict summarizes who opened /dev/vhost-vsock and created AF_VSOCK
// sockets, and whether any traced process could have left netns C.
type TraceVerdict struct {
	VhostOpeners  []int        `json:"vhost_openers"`
	VsockSockets  []int        `json:"vsock_socket_creators"`
	NetNSChanges  []TraceEvent `json:"netns_changes"`
	OpenedInChild bool         `json:"opened_in_child"`
	RootPID       int          `json:"root_pid"`
	RootNetNS     string       `json:"root_netns"`
	ChildNetNS    string       `json:"child_netns"`
	RootInChild   bool         `json:"root_in_child"`
	OutsideTree   []int        `json:"outside_tree_pids,omitempty"`
}

var (
	traceLine       = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+(\w+)\((.*)\)\s+=\s+(-?\d+|\?)`)
	traceUnfinished = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+(\w+)\((.*?)\s*<unfinished \.\.\.>$`)
	traceResumed    = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+<\.\.\. (\w+) resumed>(.*)\)\s+=\s+(-?\d+|\?)`)
)

// ParseTrace reads an strace -f log (one "PID syscall(args) = ret" per
// line). Calls split by another thread into "<unfinished ...>" and
// "<... resumed>" halves are joined, so flags in the first half (e.g.
// unshare(CLONE_NEWNET <unfinished ...>) are never lost. Signals and exits
// are ignored; only successful calls are returned.
func ParseTrace(r io.Reader) ([]TraceEvent, error) {
	var out []TraceEvent
	pending := map[string]string{} // pid/syscall -> args of the unfinished half
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	add := func(pidStr, syscall, args, ret string) {
		if strings.HasPrefix(ret, "-") || ret == "?" {
			return
		}
		pid, _ := strconv.Atoi(pidStr)
		out = append(out, TraceEvent{PID: pid, Syscall: syscall, Args: args, Result: ret})
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if m := traceUnfinished.FindStringSubmatch(line); m != nil {
			pending[m[1]+"/"+m[2]] = m[3]
			continue
		}
		if m := traceResumed.FindStringSubmatch(line); m != nil {
			key := m[1] + "/" + m[2]
			args := pending[key] + strings.TrimPrefix(m[3], " ")
			delete(pending, key)
			add(m[1], m[2], args, m[4])
			continue
		}
		if m := traceLine.FindStringSubmatch(line); m != nil {
			add(m[1], m[2], m[3], m[4])
		}
	}
	return out, sc.Err()
}

// TraceInput is everything AnalyzeTrace needs to tie a trace to C.
type TraceInput struct {
	Events []TraceEvent
	// RootPID is the first traced process (the shim strace started). 0
	// takes the PID of the first event.
	RootPID int
	// RootNetNS is the netns ("net:[N]") the traced root started in, as
	// recorded by shim-wrap after setns(C) and before exec.
	RootNetNS string
	// ChildNetNS is C ("net:[N]") from the generation's FD-bound namespace.
	ChildNetNS string
}

// AnalyzeTrace proves /dev/vhost-vsock was opened and AF_VSOCK sockets were
// created inside C:
//
//   - the traced root started in C (RootNetNS == ChildNetNS);
//   - every opener and socket creator descends from the root (clone,
//     clone3, fork, vfork results), so nothing outside the tree counts;
//   - no traced process ever called setns/unshare/clone with CLONE_NEWNET
//     (setns with nstype 0 is treated as a possible netns change too).
//
// Pair it with VerifyNoForeignVsockFDs on the live shim and QEMU pids: the
// trace proves where the fds were made, the fd scan proves none were
// inherited from the global namespace.
func AnalyzeTrace(in TraceInput) TraceVerdict {
	v := TraceVerdict{RootPID: in.RootPID, RootNetNS: in.RootNetNS, ChildNetNS: in.ChildNetNS}
	if v.RootPID == 0 && len(in.Events) > 0 {
		v.RootPID = in.Events[0].PID
	}
	tree := map[int]bool{v.RootPID: true}
	for _, e := range in.Events {
		switch e.Syscall {
		case "clone", "clone3", "fork", "vfork":
			if child, err := strconv.Atoi(e.Result); err == nil && child > 0 && tree[e.PID] {
				tree[child] = true
			}
		}
	}
	for _, e := range in.Events {
		if !tree[e.PID] {
			v.OutsideTree = append(v.OutsideTree, e.PID)
			continue
		}
		switch e.Syscall {
		case "open", "openat", "openat2":
			if strings.Contains(e.Args, `"`+VhostVsockDev+`"`) {
				v.VhostOpeners = append(v.VhostOpeners, e.PID)
			}
		case "socket":
			if strings.HasPrefix(e.Args, "AF_VSOCK") || strings.HasPrefix(e.Args, "40,") {
				v.VsockSockets = append(v.VsockSockets, e.PID)
			}
		case "setns":
			if strings.Contains(e.Args, "CLONE_NEWNET") || strings.HasSuffix(strings.TrimSpace(e.Args), ", 0") {
				v.NetNSChanges = append(v.NetNSChanges, e)
			}
		case "unshare", "clone", "clone3":
			if strings.Contains(e.Args, "CLONE_NEWNET") {
				v.NetNSChanges = append(v.NetNSChanges, e)
			}
		}
	}
	v.RootInChild = in.ChildNetNS != "" && in.RootNetNS == in.ChildNetNS
	v.OpenedInChild = v.RootInChild && len(v.VhostOpeners) > 0 && len(v.VsockSockets) > 0 && len(v.NetNSChanges) == 0
	return v
}

// Err returns a refusal unless the trace proves the opens happened in C.
func (v TraceVerdict) Err() error {
	switch {
	case v.ChildNetNS == "" || v.RootNetNS == "":
		return fmt.Errorf("%w: trace root netns or child netns not recorded", ErrRefused)
	case !v.RootInChild:
		return fmt.Errorf("%w: traced root pid %d started in %s, not child %s", ErrRefused, v.RootPID, v.RootNetNS, v.ChildNetNS)
	case len(v.VhostOpeners) == 0:
		return fmt.Errorf("%w: no process in the traced tree opened %s", ErrRefused, VhostVsockDev)
	case len(v.VsockSockets) == 0:
		return fmt.Errorf("%w: no process in the traced tree created an AF_VSOCK socket", ErrRefused)
	case len(v.NetNSChanges) > 0:
		e := v.NetNSChanges[0]
		return fmt.Errorf("%w: pid %d changed netns: %s(%s)", ErrRefused, e.PID, e.Syscall, e.Args)
	}
	return nil
}
