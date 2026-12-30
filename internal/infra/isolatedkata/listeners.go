// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
)

// Listeners observes what may still be listening for a sandbox generation; it
// implements isolatedteardown.ListenerState and fails closed.
type Listeners struct{ L *Launcher }

// OpenListeners returns 0 only when an actual vsock dump of the child netns (through
// the retained handle, or the bind mount before unmount, or the durable
// verified_closed record of such a dump) observed no sockets, every tracked sandbox
// is revoked, any inference channel is revoked with no open stream, and the netns
// path is now gone. Everything else fails closed.
func (o Listeners) OpenListeners(_ context.Context, gen string) (int, error) {
	if o.L == nil || !isolatedproto.ValidSandboxGeneration(gen) {
		return 0, fmt.Errorf("isolated kata: cannot observe listeners of %q", gen)
	}
	o.L.mu.Lock()
	sb := o.L.sbx[gen]
	v, observed := o.L.verdicts[gen]
	o.L.mu.Unlock()
	if sb != nil {
		if !sb.isRevoked() {
			return 1, nil
		}
		if ch := sb.inferenceChannel(); ch != nil && (!ch.Revoked() || ch.ActiveConns() > 0) {
			return max(ch.ActiveConns(), 1), nil
		}
	}
	path, err := o.L.cfg.NetNS.Path(gen)
	if err != nil {
		return 0, fmt.Errorf("isolated kata: netns path: %w", err)
	}
	if _, err := os.Lstat(path); err == nil {
		return 0, errors.New("isolated kata: child netns still present, listeners unverifiable")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("isolated kata: netns path: %w", err)
	}
	if !observed {
		return 0, errors.New("isolated kata: no listener observation of the child netns, listeners unverifiable")
	}
	if v.err != nil {
		return max(v.open, 0), v.err
	}
	return 0, nil
}
