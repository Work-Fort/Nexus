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
// `strace -f -e trace=openat,open,socket,setns,unshare,clone,clone3` log.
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
}

var traceLine = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+(\w+)\((.*)\)\s+=\s+(-?\d+|\?)`)

// ParseTrace reads an strace -f log (one "PID syscall(args) = ret" per
// line). Unfinished/resumed lines and signals are ignored; only successful
// calls are returned.
func ParseTrace(r io.Reader) ([]TraceEvent, error) {
	var out []TraceEvent
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		m := traceLine.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		if strings.HasPrefix(m[4], "-") || m[4] == "?" {
			continue
		}
		pid, _ := strconv.Atoi(m[1])
		out = append(out, TraceEvent{PID: pid, Syscall: m[2], Args: m[3], Result: m[4]})
	}
	return out, sc.Err()
}

// AnalyzeTrace proves the opener of /dev/vhost-vsock ran inside C. The
// driver starts the traced tree (kata shim and its QEMU) already inside C,
// so the only ways out are setns/unshare with CLONE_NEWNET (or a clone
// flag of CLONE_NEWNET, which only makes a new namespace, not the global
// one, but is still refused). A tree that never changed netns and that
// opened /dev/vhost-vsock therefore opened it in C.
func AnalyzeTrace(events []TraceEvent) TraceVerdict {
	var v TraceVerdict
	for _, e := range events {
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
	v.OpenedInChild = len(v.VhostOpeners) > 0 && len(v.NetNSChanges) == 0
	return v
}

// Err returns a refusal unless the trace proves the open happened in C.
func (v TraceVerdict) Err() error {
	if len(v.VhostOpeners) == 0 {
		return fmt.Errorf("%w: no process opened %s in the trace", ErrRefused, VhostVsockDev)
	}
	if len(v.NetNSChanges) > 0 {
		e := v.NetNSChanges[0]
		return fmt.Errorf("%w: pid %d changed netns: %s(%s)", ErrRefused, e.PID, e.Syscall, e.Args)
	}
	return nil
}
