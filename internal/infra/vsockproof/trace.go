// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// TraceEvent is one namespace- or vsock-relevant syscall from an
// `strace -f -y -e trace=open,openat,openat2,socket,setns,unshare,clone,clone3` log.
type TraceEvent struct {
	PID     int    `json:"pid"`
	Syscall string `json:"syscall"`
	Args    string `json:"args"`
	Result  string `json:"result"`
	// ResultPath is the -y decoration of the returned fd ("/dev/vhost-vsock",
	// "socket:[N]"), if any.
	ResultPath string `json:"result_path,omitempty"`
	// StracePID is the returned pid translated into strace's PID namespace
	// by --decode-pids=pidns ("= 2 /* 112 in strace's PID NS */"), or 0.
	// A thread cloned inside virtiofsd's private PID namespace returns its
	// in-namespace id while strace prefixes its own lines with this one.
	StracePID int `json:"strace_pid,omitempty"`
	// Seq orders events by when the call started (the line of its first
	// half for calls split into "<unfinished ...>"/"<... resumed>").
	Seq int `json:"seq"`
}

// TraceVerdict summarizes who opened /dev/vhost-vsock and created AF_VSOCK
// sockets, in which netns each did, and whether any traced task could have
// left netns C.
type TraceVerdict struct {
	VhostOpeners  []int        `json:"vhost_openers"`
	VsockSockets  []int        `json:"vsock_socket_creators"`
	NetNSChanges  []TraceEvent `json:"netns_changes"` // refused netns transitions
	AllowedSetns  []TraceEvent `json:"allowed_setns,omitempty"`
	PrivateTasks  []int        `json:"private_netns_tasks,omitempty"`
	OpenedInChild bool         `json:"opened_in_child"`
	RootPID       int          `json:"root_pid"`
	RootNetNS     string       `json:"root_netns"`
	ChildNetNS    string       `json:"child_netns"`
	// ChildNetNSPath is C's verified bind-mount path, if any; PathTampered
	// lists traced calls that changed it or an ancestor directory.
	ChildNetNSPath string   `json:"child_netns_path,omitempty"`
	PathTampered   []string `json:"child_netns_path_tampered,omitempty"`
	RootInChild    bool     `json:"root_in_child"`
	OutsideTree    []int    `json:"outside_tree_pids,omitempty"`
	Violations     []string `json:"violations,omitempty"`
	// lineage is every task's final parent/tree/private state (latest
	// incarnation of a reused pid).
	lineage map[int]traceTask
}

type traceTask struct {
	parent  int
	inTree  bool
	private bool
}

// InTracedTree reports whether pid is a task of the traced tree (the root
// or a proven descendant of it).
func (v TraceVerdict) InTracedTree(pid int) bool {
	t, ok := v.lineage[pid]
	return ok && t.inTree
}

// IsPrivate reports whether pid is in a private-netns subtree.
func (v TraceVerdict) IsPrivate(pid int) bool { return v.lineage[pid].private }

// DescendsFrom reports whether child is a strict descendant of ancestor in
// the traced parent graph.
func (v TraceVerdict) DescendsFrom(child, ancestor int) bool {
	if !v.InTracedTree(child) || !v.InTracedTree(ancestor) || child == ancestor {
		return false
	}
	p := child
	for range len(v.lineage) + 1 {
		t, ok := v.lineage[p]
		if !ok || t.parent == 0 {
			return false
		}
		if t.parent == ancestor {
			return true
		}
		p = t.parent
	}
	return false
}

// stracePIDNS matches the optional --decode-pids=pidns translation of a
// returned pid.
const stracePIDNS = `(?:\s*/\*\s*(\d+) in strace's PID NS\s*\*/)?`

var (
	traceLine       = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+(\w+)\((.*)\)\s+=\s+(-?\d+|\?)(?:<([^>]*)>)?` + stracePIDNS)
	traceUnfinished = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+(\w+)\((.*?)\s*<unfinished \.\.\.>$`)
	traceResumed    = regexp.MustCompile(`^(?:\[pid\s+)?(\d+)\]?\s+<\.\.\. (\w+) resumed>(.*)\)\s+=\s+(-?\d+|\?)(?:<([^>]*)>)?` + stracePIDNS)
	// setnsArgs matches the -y decorated first setns argument:
	// "19<net:[4026533245]>, CLONE_NEWNET".
	setnsArgs = regexp.MustCompile(`^\s*(-?\d+)(?:<([^>]*)>)?\s*,\s*(.*?)\s*$`)
)

// ParseTrace reads an strace -f log (one "PID syscall(args) = ret" per
// line). Calls split by another thread into "<unfinished ...>" and
// "<... resumed>" halves are joined and keep the position of their first
// half, so flags in the first half are never lost and a clone is ordered
// before anything its child does. Signals and exits are ignored; only
// successful calls are returned, ordered by Seq.
func ParseTrace(r io.Reader) ([]TraceEvent, error) {
	var out []TraceEvent
	type half struct {
		args string
		seq  int
	}
	pending := map[string]half{} // pid/syscall -> unfinished half
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	add := func(pidStr, syscall, args, ret, path, nsPID string, seq int) {
		if strings.HasPrefix(ret, "-") || ret == "?" {
			return
		}
		pid, _ := strconv.Atoi(pidStr)
		sp, _ := strconv.Atoi(nsPID)
		out = append(out, TraceEvent{PID: pid, Syscall: syscall, Args: args, Result: ret, ResultPath: path, StracePID: sp, Seq: seq})
	}
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if m := traceUnfinished.FindStringSubmatch(line); m != nil {
			pending[m[1]+"/"+m[2]] = half{m[3], n}
			continue
		}
		if m := traceResumed.FindStringSubmatch(line); m != nil {
			key := m[1] + "/" + m[2]
			h, ok := pending[key]
			if !ok {
				h.seq = n
			}
			delete(pending, key)
			add(m[1], m[2], h.args+strings.TrimPrefix(m[3], " "), m[4], m[5], m[6], h.seq)
			continue
		}
		if m := traceLine.FindStringSubmatch(line); m != nil {
			add(m[1], m[2], m[3], m[4], m[5], m[6], n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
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
	// ChildNetNSPath is C's bind-mount path, set only after the caller
	// proved it is an nsfs file in a root-only directory whose inode is C
	// and that shim-wrap recorded the same path. strace -y prints a setns
	// fd opened from a bind-mounted nsfs file as that path, not "net:[N]".
	// Empty refuses every path-named setns target.
	ChildNetNSPath string
}

// netns states a traced task can be in besides a "net:[N]" identity.
const (
	nsPrivate = "private" // a fresh netns from unshare/clone(CLONE_NEWNET)
	nsUnknown = "unknown" // could not be proven
)

type taskState struct {
	netns    string
	private  bool // in (or descended from) a private self-sandbox netns
	inTree   bool
	cloneSeq int // Seq of the clone that created it (0: root or unknown)
	parent   int // traced parent pid (0: root or unknown)
}

type cloneRecord struct {
	parent int
	flags  string
	seq    int
}

// childPID is the pid a clone event created, in strace's PID namespace.
func childPID(e TraceEvent) int {
	if e.StracePID > 0 {
		return e.StracePID
	}
	child, err := strconv.Atoi(e.Result)
	if err != nil || child <= 0 {
		return 0
	}
	return child
}

// pathMutators lists, per path-changing syscall, the (dirfd, path) argument
// positions that name a path it changes (dirfd -1: none).
var pathMutators = map[string][][2]int{
	"mount":      {{-1, 1}},
	"umount2":    {{-1, 0}},
	"umount":     {{-1, 0}},
	"move_mount": {{2, 3}},
	"rename":     {{-1, 0}, {-1, 1}},
	"renameat":   {{0, 1}, {2, 3}},
	"renameat2":  {{0, 1}, {2, 3}},
	"unlink":     {{-1, 0}},
	"unlinkat":   {{0, 1}},
	"rmdir":      {{-1, 0}},
	"symlink":    {{-1, 1}},
	"symlinkat":  {{1, 2}},
}

// splitArgs splits strace arguments at top-level commas, keeping quoted
// strings and {}/[]/<> groups whole.
func splitArgs(args string) []string {
	var out []string
	depth, start, quoted := 0, 0, false
	for i := 0; i < len(args); i++ {
		c := args[i]
		switch {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[' || c == '<' || c == '(':
			depth++
		case c == '}' || c == ']' || c == '>' || c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(args[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(args[start:]))
}

// mutatedPaths returns the paths a mount/unlink/rename/symlink call
// changes, resolving relative paths against the -y decorated dirfd. ok is
// false if a changed path could not be resolved.
func mutatedPaths(e TraceEvent) (paths []string, ok bool) {
	pos, isMut := pathMutators[e.Syscall]
	if !isMut {
		return nil, true
	}
	toks := splitArgs(e.Args)
	if e.Syscall == "mount" && len(toks) > 3 {
		flags := toks[3]
		if !strings.Contains(flags, "MS_BIND") && !strings.Contains(flags, "MS_MOVE") && !strings.Contains(flags, "MS_REMOUNT") &&
			(strings.Contains(flags, "MS_SHARED") || strings.Contains(flags, "MS_PRIVATE") || strings.Contains(flags, "MS_SLAVE") || strings.Contains(flags, "MS_UNBINDABLE")) {
			return nil, true // propagation change only
		}
	}
	ok = true
	for _, p := range pos {
		if p[1] >= len(toks) {
			ok = false
			continue
		}
		raw := toks[p[1]]
		if !strings.HasPrefix(raw, `"`) {
			if raw == "NULL" || raw == `""` {
				continue
			}
			ok = false
			continue
		}
		s, err := strconv.Unquote(strings.TrimSuffix(raw, "..."))
		if err != nil || strings.HasSuffix(raw, "...") {
			ok = false
			continue
		}
		if !strings.HasPrefix(s, "/") {
			dir := ""
			if p[0] >= 0 && p[0] < len(toks) {
				if _, d, found := strings.Cut(toks[p[0]], "<"); found {
					dir = strings.TrimSuffix(d, ">")
				}
			}
			if !strings.HasPrefix(dir, "/") {
				ok = false
				continue
			}
			s = dir + "/" + s
		}
		paths = append(paths, path.Clean(s))
	}
	return paths, ok
}

// touchesPath reports whether changing p can change what target resolves to:
// p is target or one of its ancestor directories.
func touchesPath(p, target string) bool {
	return p == target || p == "/" || strings.HasPrefix(target, p+"/")
}

func isClone(sc string) bool {
	return sc == "clone" || sc == "clone3" || sc == "fork" || sc == "vfork"
}

func isNetNSUnshare(e TraceEvent) bool {
	return (e.Syscall == "unshare" || e.Syscall == "clone" || e.Syscall == "clone3") && strings.Contains(e.Args, "CLONE_NEWNET")
}

// AnalyzeTrace proves /dev/vhost-vsock was opened and AF_VSOCK sockets were
// created inside C:
//
//   - the traced root started in C (RootNetNS == ChildNetNS);
//   - the parent->child graph (clone, clone3, fork, vfork results, in any
//     line order) ties every traced task to the root; a task of unknown
//     ancestry fails closed;
//   - each task's netns is tracked in call order from the root's, inherited
//     at clone; every /dev/vhost-vsock open and AF_VSOCK socket is made by a
//     task proven to be in C;
//   - the only allowed setns is C -> C, proven by the strace -y target
//     "net:[C]"; an unresolved target, a foreign netns, or nstype 0 not
//     targeting C fails closed;
//   - a task that unshares or is cloned into a new netns (virtiofsd's
//     self-sandbox) and all its descendants are private: they must never
//     open /dev/vhost-vsock, create an AF_VSOCK socket or setns a netns.
//
// Pair it with VerifyNoForeignVsockFDs on the live shim and QEMU pids: the
// trace proves where the fds were made, the fd scan proves none were
// inherited from the global namespace.
func AnalyzeTrace(in TraceInput) TraceVerdict {
	v := TraceVerdict{RootPID: in.RootPID, RootNetNS: in.RootNetNS, ChildNetNS: in.ChildNetNS, ChildNetNSPath: in.ChildNetNSPath}
	events := slices.Clone(in.Events)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Seq < events[j].Seq })
	if v.RootPID == 0 && len(events) > 0 {
		v.RootPID = events[0].PID
	}
	v.RootInChild = in.ChildNetNS != "" && in.RootNetNS == in.ChildNetNS

	// parents holds every clone that returned a pid, in call order; a pid
	// can appear more than once if it was reused after an exit.
	parents := map[int][]cloneRecord{}
	for _, e := range events {
		if !isClone(e.Syscall) {
			continue
		}
		child := childPID(e)
		if child == 0 {
			continue
		}
		parents[child] = append(parents[child], cloneRecord{parent: e.PID, flags: e.Args, seq: e.Seq})
	}
	used := map[int]int{} // pid -> clone records consumed

	tasks := map[int]*taskState{v.RootPID: {netns: in.RootNetNS, inTree: true}}
	if in.RootNetNS == "" {
		tasks[v.RootPID].netns = nsUnknown
	}
	inherit := func(pid int, rec cloneRecord, p *taskState) *taskState {
		t := &taskState{netns: p.netns, private: p.private, inTree: p.inTree, cloneSeq: rec.seq, parent: rec.parent}
		if strings.Contains(rec.flags, "CLONE_NEWNET") {
			t.netns, t.private = nsPrivate, true
		}
		tasks[pid] = t
		return t
	}
	// state resolves a task lazily: a child seen before its parent's clone
	// line inherits its parent's current state (the parent is inside the
	// clone call, so it cannot have switched netns since).
	var state func(pid int, depth int) *taskState
	state = func(pid int, depth int) *taskState {
		if t, ok := tasks[pid]; ok {
			return t
		}
		recs := parents[pid]
		if used[pid] >= len(recs) || depth > len(parents)+1 {
			t := &taskState{netns: nsUnknown}
			tasks[pid] = t
			return t
		}
		rec := recs[used[pid]]
		used[pid]++
		return inherit(pid, rec, state(rec.parent, depth+1))
	}
	// cloned applies a clone in call order. If the child was already
	// resolved from this same clone it is kept; otherwise (pid reuse) it is
	// re-created from its parent's current state.
	cloned := func(e TraceEvent, parent *taskState) {
		child := childPID(e)
		if child == 0 || child == v.RootPID {
			return
		}
		if t, ok := tasks[child]; ok && t.cloneSeq == e.Seq {
			return
		}
		recs := parents[child]
		for i, rec := range recs {
			if rec.seq == e.Seq {
				used[child] = i + 1
				inherit(child, rec, parent)
				return
			}
		}
	}
	refuse := func(e TraceEvent, why string) {
		v.NetNSChanges = append(v.NetNSChanges, e)
		v.Violations = append(v.Violations, fmt.Sprintf("pid %d %s: %s(%s)", e.PID, why, e.Syscall, e.Args))
	}
	// leave marks a task that made a refused netns switch as no longer
	// proven to be in C.
	leave := func(t *taskState, target string) {
		if t.private {
			return
		}
		if strings.HasPrefix(target, "net:[") && target != in.ChildNetNS {
			t.netns = target
		} else {
			t.netns = nsUnknown
		}
	}
	var pathSetns []TraceEvent // setns accepted by C's verified path
	var tamper []string
	outside := map[int]bool{}
	for _, e := range events {
		t := state(e.PID, 0)
		if !t.inTree {
			if !outside[e.PID] {
				outside[e.PID] = true
				v.OutsideTree = append(v.OutsideTree, e.PID)
				v.Violations = append(v.Violations, fmt.Sprintf("pid %d does not descend from root pid %d", e.PID, v.RootPID))
			}
			continue
		}
		inC := !t.private && in.ChildNetNS != "" && t.netns == in.ChildNetNS
		if isClone(e.Syscall) {
			cloned(e, t)
		}
		if in.ChildNetNSPath != "" && !t.private {
			paths, ok := mutatedPaths(e)
			if !ok {
				tamper = append(tamper, fmt.Sprintf("pid %d made an unresolved %s(%s)", e.PID, e.Syscall, e.Args))
			}
			for _, p := range paths {
				if touchesPath(p, in.ChildNetNSPath) {
					tamper = append(tamper, fmt.Sprintf("pid %d changed %s with %s(%s)", e.PID, p, e.Syscall, e.Args))
				}
			}
		}
		switch e.Syscall {
		case "open", "openat", "openat2":
			if strings.Contains(e.Args, `"`+VhostVsockDev+`"`) || e.ResultPath == VhostVsockDev {
				if !inC {
					v.Violations = append(v.Violations, fmt.Sprintf("pid %d opened %s in %s, not child %s", e.PID, VhostVsockDev, t.netns, in.ChildNetNS))
				} else {
					v.VhostOpeners = append(v.VhostOpeners, e.PID)
				}
			}
		case "socket":
			if strings.HasPrefix(e.Args, "AF_VSOCK") || strings.HasPrefix(e.Args, "40,") {
				if !inC {
					v.Violations = append(v.Violations, fmt.Sprintf("pid %d created an AF_VSOCK socket in %s, not child %s", e.PID, t.netns, in.ChildNetNS))
				} else {
					v.VsockSockets = append(v.VsockSockets, e.PID)
				}
			}
		case "setns":
			m := setnsArgs.FindStringSubmatch(e.Args)
			if m == nil {
				refuse(e, "made an unparsable setns")
				continue
			}
			target, nstype := m[2], m[3]
			netType := strings.Contains(nstype, "CLONE_NEWNET") || nstype == "0"
			isNetTarget := strings.HasPrefix(target, "net:[")
			switch {
			case !netType && !strings.Contains(nstype, "CLONE_NEW"):
				refuse(e, "made a setns with an unrecognized nstype")
			case !netType && target != "" && !isNetTarget && !strings.HasPrefix(target, "pidfd") && !strings.Contains(target, "[pidfd]"):
				// Another namespace type (mnt, user, ...) with a resolved
				// non-net target: no netns change.
			case !netType && (strings.HasPrefix(target, "pidfd") || strings.Contains(target, "[pidfd]")):
				// pidfd setns without CLONE_NEWNET keeps the netns.
			case !netType:
				refuse(e, "made a setns whose target is unresolved or a netns")
				leave(t, target)
			case t.private:
				refuse(e, "in a private netns subtree called setns")
			case target == "":
				refuse(e, "made a setns with an unresolved target (strace -y missing?)")
				leave(t, target)
			case !isNetTarget && (in.ChildNetNSPath == "" || target != in.ChildNetNSPath):
				refuse(e, "made a netns setns to a non-netns target "+target)
				leave(t, target)
			case isNetTarget && target != in.ChildNetNS:
				refuse(e, "switched to foreign netns "+target)
				leave(t, target)
			case !inC:
				refuse(e, "switched into child netns from "+t.netns)
				leave(t, target)
			case !isNetTarget:
				// target == the verified ChildNetNSPath; valid only if no
				// traced task changed that path (checked at the end).
				pathSetns = append(pathSetns, e)
				v.AllowedSetns = append(v.AllowedSetns, e)
			default:
				v.AllowedSetns = append(v.AllowedSetns, e)
			}
		case "unshare", "clone", "clone3":
			if e.Syscall == "unshare" && strings.Contains(e.Args, "CLONE_NEWNET") {
				t.netns, t.private = nsPrivate, true
			}
		}
	}
	if len(tamper) > 0 {
		v.PathTampered = tamper
		for _, e := range pathSetns {
			v.NetNSChanges = append(v.NetNSChanges, e)
			v.Violations = append(v.Violations, fmt.Sprintf("pid %d setns by path %s, but the path was changed: %s", e.PID, in.ChildNetNSPath, tamper[0]))
		}
	}
	v.lineage = make(map[int]traceTask, len(tasks))
	for pid, t := range tasks {
		v.lineage[pid] = traceTask{parent: t.parent, inTree: t.inTree, private: t.private}
		if t.private && t.inTree {
			v.PrivateTasks = append(v.PrivateTasks, pid)
		}
	}
	slices.Sort(v.PrivateTasks)
	v.OpenedInChild = v.RootInChild && len(v.VhostOpeners) > 0 && len(v.VsockSockets) > 0 && len(v.Violations) == 0
	return v
}

// Err returns a refusal unless the trace proves the opens happened in C.
func (v TraceVerdict) Err() error {
	switch {
	case v.ChildNetNS == "" || v.RootNetNS == "":
		return fmt.Errorf("%w: trace root netns or child netns not recorded", ErrRefused)
	case !v.RootInChild:
		return fmt.Errorf("%w: traced root pid %d started in %s, not child %s", ErrRefused, v.RootPID, v.RootNetNS, v.ChildNetNS)
	case len(v.Violations) > 0:
		return fmt.Errorf("%w: %s", ErrRefused, v.Violations[0])
	case len(v.VhostOpeners) == 0:
		return fmt.Errorf("%w: no process in the traced tree opened %s", ErrRefused, VhostVsockDev)
	case len(v.VsockSockets) == 0:
		return fmt.Errorf("%w: no process in the traced tree created an AF_VSOCK socket", ErrRefused)
	}
	return nil
}
