// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

const (
	helperTimeout   = 30 * time.Second
	maxHelperStderr = 4 << 10
)

// limitedBuffer keeps at most max bytes and fails the write that exceeds it.
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errors.New("output too large")
	}
	return b.Buffer.Write(p)
}

// tailBuffer keeps the first max bytes and drops the rest.
type tailBuffer struct {
	bytes.Buffer
	max int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	if n := b.max - b.Len(); n > 0 {
		b.Buffer.Write(p[:min(n, len(p))])
	}
	return len(p), nil
}

// runHelper runs a setcap helper with a bounded run time and output and decodes its response
// into out (nil: the response is ignored).
func runHelper(ctx context.Context, bin string, in, out any, extra []*os.File, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = time.Second
	// The helpers read only the runtime directory, to find the caller's own netns root.
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	cmd.Env = []string{"XDG_RUNTIME_DIR=" + runtimeDir}
	cmd.ExtraFiles = extra
	if in != nil {
		var req bytes.Buffer
		if err := isolatedproto.Encode(&req, in); err != nil {
			return err
		}
		cmd.Stdin = &req
	}
	stdout, stderr := &limitedBuffer{max: isolatedproto.MaxMessage}, &tailBuffer{max: maxHelperStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	op := filepath.Base(bin)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("isolated kata: %s: %w: %s", op, err, strings.TrimSpace(stderr.String()))
	}
	if out == nil {
		return nil
	}
	if err := isolatedproto.Decode(stdout, out); err != nil {
		return fmt.Errorf("isolated kata: %s response: %w", op, err)
	}
	return nil
}

// HelperNetNS is a NetNS for a daemon that is not root: every privileged step runs in
// nexus-isolated-netns.
type HelperNetNS struct {
	Bin  string // nexus-isolated-netns
	Root string // see vsockproof.ParseIsolatedRoot
	// Identify reads the identity of a received socket; default vsockproof.IdentifySocket.
	// Overridable for tests.
	Identify func(*os.File) (vsockproof.SocketIdentity, error)
	// VerifyGate checks the gate mount at path against the pinned gate at source; default
	// vsockproof.VerifyGateBind. Overridable for tests, which cannot mount.
	VerifyGate func(path, source string) error

	mu        sync.Mutex
	permitted map[string]uint32 // generation -> port of a listener not yet transferred
	listeners map[string]uint64 // generation -> inode of its transferred listener
}

var _ interface {
	NetNS
	ListenerPermitter
} = (*HelperNetNS)(nil)

func (n *HelperNetNS) run(ctx context.Context, out any, extra []*os.File, args ...string) error {
	return runHelper(ctx, n.Bin, nil, out, extra, append([]string{"-root", n.Root}, args...)...)
}

// Path returns the bind-mount path of a generation's child netns.
func (n *HelperNetNS) Path(gen string) (string, error) {
	return vsockproof.Roots{NetNS: n.Root}.NSPath(gen)
}

func (n *HelperNetNS) Create(gen string) (ChildNS, error) {
	path, err := n.Path(gen)
	if err != nil {
		return nil, err
	}
	var info isolatedproto.NetNSInfo
	if err := n.run(context.Background(), &info, nil, "create", gen); err != nil {
		return nil, err
	}
	if info.Generation != gen || info.Path != path || info.Inode == 0 {
		return nil, errors.Join(fmt.Errorf("isolated kata: helper created %+v, want generation %s at %s", info, gen, path), n.Teardown(gen))
	}
	return &helperChild{n: n, gen: gen, path: path, inode: info.Inode}, nil
}

// BindGate has the helper mount its pinned gate read-only for gen. That must be the same file as
// source, this daemon's own pinned gate.
func (n *HelperNetNS) BindGate(gen, source string) (string, error) {
	want, err := vsockproof.Roots{NetNS: n.Root}.GatePath(gen)
	if err != nil {
		return "", err
	}
	var m isolatedproto.GateMount
	if err := n.run(context.Background(), &m, nil, "gate", gen); err != nil {
		return "", err
	}
	if m.Generation != gen || m.Path != want {
		return "", fmt.Errorf("isolated kata: helper mounted the gate of %q at %s, want %s at %s", m.Generation, m.Path, gen, want)
	}
	verify := n.VerifyGate
	if verify == nil {
		verify = vsockproof.VerifyGateBind
	}
	if err := verify(want, source); err != nil {
		return "", fmt.Errorf("isolated kata: gate mount: %w", err)
	}
	return want, nil
}

func (n *HelperNetNS) Teardown(gen string) error {
	n.mu.Lock()
	delete(n.permitted, gen)
	delete(n.listeners, gen)
	n.mu.Unlock()
	return n.run(context.Background(), nil, nil, "teardown", gen)
}

func (n *HelperNetNS) inspect(gen string) (isolatedproto.Inspection, error) {
	var r isolatedproto.Inspection
	if err := n.run(context.Background(), &r, nil, "inspect", gen); err != nil {
		return r, err
	}
	if r.Generation != gen || r.NSInode == 0 {
		return r, fmt.Errorf("isolated kata: helper inspected generation %q (inode %d), want %s", r.Generation, r.NSInode, gen)
	}
	return r, nil
}

// DumpVsockAt dumps the vsock sockets of the child netns bind-mounted at path, which must be a
// generation's own.
func (n *HelperNetNS) DumpVsockAt(path string) ([]vsockproof.VsockSocket, error) {
	gen := filepath.Base(path)
	if want, err := n.Path(gen); err != nil || want != path {
		return nil, fmt.Errorf("isolated kata: %s is not a child netns path beneath %s", path, n.Root)
	}
	r, err := n.inspect(gen)
	return r.ChildVsock, err
}

func (n *HelperNetNS) Orphans(live map[string]bool) ([]string, error) {
	// Nothing was ever created: a daemon without the helpers has nothing to clean.
	if _, err := os.Lstat(n.Root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var l isolatedproto.List
	if err := n.run(context.Background(), &l, nil, "list"); err != nil {
		return nil, err
	}
	var out []string
	for _, g := range l.Generations {
		if !isolatedproto.ValidSandboxGeneration(g) {
			return nil, fmt.Errorf("isolated kata: helper listed %q", g)
		}
		if !live[g] {
			out = append(out, g)
		}
	}
	return out, nil
}

// Check reports whether the helper can be run and accepts the root.
func (n *HelperNetNS) Check(ctx context.Context) error {
	var l isolatedproto.List
	return n.run(ctx, &l, nil, "list")
}

func (n *HelperNetNS) HostInode() (string, error) { return vsockproof.NetNSInode("/proc", os.Getpid()) }

// HostVsock needs no privilege: the daemon runs in the host root netns.
func (n *HelperNetNS) HostVsock() ([]vsockproof.VsockSocket, error) { return vsockproof.DumpVsock(nil) }

// PermitListener allows one listener transfer for gen.
func (n *HelperNetNS) PermitListener(gen string, port uint32) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.permitted == nil {
		n.permitted = map[string]uint32{}
	}
	n.permitted[gen] = port
}

// Listen receives the AF_VSOCK listener the helper binds on port inside the child netns at
// nsPath. It is refused unless the launcher permitted it for this generation, so an offline
// sandbox never gets one. The socket is returned only once its identity matches what the child
// netns shows as its one listener.
func (n *HelperNetNS) Listen(nsPath string, port uint32) (*os.File, error) {
	if err := vsockproof.ValidateListenerPort(port); err != nil {
		return nil, err
	}
	gen := filepath.Base(nsPath)
	if want, err := n.Path(gen); err != nil || want != nsPath {
		return nil, fmt.Errorf("%w: %s is not a child netns path beneath %s", ErrChannelRefused, nsPath, n.Root)
	}
	n.mu.Lock()
	allowed, ok := n.permitted[gen]
	delete(n.permitted, gen)
	n.mu.Unlock()
	if !ok || allowed != port {
		return nil, fmt.Errorf("%w: no listener on port %d is permitted for generation %s", ErrChannelRefused, port, gen)
	}
	f, msg, err := n.transfer(gen, port)
	if err != nil {
		return nil, err
	}
	if err := n.verifyListener(f, msg, gen, port); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %w", ErrChannelRefused, err)
	}
	n.mu.Lock()
	if n.listeners == nil {
		n.listeners = map[string]uint64{}
	}
	n.listeners[gen] = msg.Inode
	n.mu.Unlock()
	return f, nil
}

func (n *HelperNetNS) transfer(gen string, port uint32) (*os.File, isolatedproto.Listener, error) {
	var msg isolatedproto.Listener
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, msg, err
	}
	mine, theirs := os.NewFile(uintptr(pair[0]), "listen"), os.NewFile(uintptr(pair[1]), "listen-helper")
	defer func() { _ = mine.Close() }()
	err = n.run(context.Background(), nil, []*os.File{theirs}, "listen", gen, strconv.FormatUint(uint64(port), 10))
	// The helper has exited; without its end and this one the receive cannot block.
	_ = theirs.Close()
	b, files, rerr := vsockproof.RecvFDs(mine, 1)
	if err != nil || rerr != nil {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, msg, errors.Join(err, rerr)
	}
	if err := isolatedproto.Decode(bytes.NewReader(b), &msg); err != nil {
		_ = files[0].Close()
		return nil, msg, err
	}
	return files[0], msg, nil
}

func (n *HelperNetNS) verifyListener(f *os.File, msg isolatedproto.Listener, gen string, port uint32) error {
	if msg.Generation != gen || msg.Port != port {
		return fmt.Errorf("helper sent a listener of generation %q on port %d, want %s on %d", msg.Generation, msg.Port, gen, port)
	}
	identify := n.Identify
	if identify == nil {
		identify = vsockproof.IdentifySocket
	}
	id, err := identify(f)
	if err != nil {
		return err
	}
	r, err := n.inspect(gen)
	if err != nil {
		return err
	}
	if r.NSInode != msg.NSInode {
		return fmt.Errorf("listener was bound in netns %d, generation %s has %d", msg.NSInode, gen, r.NSInode)
	}
	return vsockproof.VerifyTransferredListener(id, port, msg.Inode, r.ChildVsock, r.HostVsock)
}

// helperChild is a child netns this process holds no descriptor of: its bind mount keeps it
// alive, and every observation is checked to be of the same namespace.
type helperChild struct {
	n         *HelperNetNS
	gen, path string
	inode     uint64
}

func (c *helperChild) Path() string  { return c.path }
func (c *helperChild) Inode() string { return "net:[" + strconv.FormatUint(c.inode, 10) + "]" }

func (c *helperChild) inspect() (isolatedproto.Inspection, error) {
	r, err := c.n.inspect(c.gen)
	if err == nil && r.NSInode != c.inode {
		err = fmt.Errorf("isolated kata: %s is netns %d, created as %d", c.path, r.NSInode, c.inode)
	}
	return r, err
}

func (c *helperChild) DumpVsock() ([]vsockproof.VsockSocket, error) {
	r, err := c.inspect()
	return r.ChildVsock, err
}

func (c *helperChild) UnixTable() ([]byte, error) {
	r, err := c.inspect()
	return r.ChildUnix, err
}

// Close has nothing to release; HelperNetNS.Teardown removes the bind mount.
func (c *helperChild) Close() error { return nil }

// ListenerInode is the inode of the listener transferred for this generation, 0 if none was.
func (c *helperChild) ListenerInode() uint64 {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	return c.n.listeners[c.gen]
}

// HelperVerifier verifies live sandboxes and their teardown through nexus-isolated-verify.
type HelperVerifier struct{ Bin string }

// VerifyLive implements Config.VerifyLive. The helper inherits output as OutputFD, the first
// descriptor after stderr.
func (v HelperVerifier) VerifyLive(ctx context.Context, r isolatedproto.LiveRequest, output *os.File) (isolatedverify.Result, error) {
	var res isolatedverify.Result
	if err := runHelper(ctx, v.Bin, r, &res, []*os.File{output}, "verify-live"); err != nil {
		return isolatedverify.Result{}, err
	}
	return res, nil
}

// VerifyTeardown implements isolatedteardown.Verifier.Host.
func (v HelperVerifier) VerifyTeardown(ctx context.Context, t isolatedteardown.Target) error {
	var res isolatedproto.TeardownResult
	if err := runHelper(ctx, v.Bin, isolatedproto.TeardownRequest{Generation: t.SandboxGeneration, Namespace: t.Namespace,
		ExpectedProcs: t.Procs, ExpectedScratchDir: t.ScratchDir}, &res, nil, "verify-teardown"); err != nil {
		return err
	}
	if !res.Verified || res.Generation != t.SandboxGeneration {
		return fmt.Errorf("isolated kata: %s did not verify generation %s", isolatedproto.VerifyHelper, t.SandboxGeneration)
	}
	return nil
}
