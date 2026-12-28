// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// Listeners observes what may still be listening for a sandbox generation; it
// implements isolatedteardown.ListenerState and fails closed.
type Listeners struct{ L *Launcher }

// OpenListeners counts a tracked sandbox whose pipes are not revoked. It returns an
// error while the child netns path exists: vsock listeners inside it cannot be
// proven absent from here.
func (o Listeners) OpenListeners(_ context.Context, gen string) (int, error) {
	if o.L == nil || !genRe.MatchString(gen) {
		return 0, fmt.Errorf("isolated kata: cannot observe listeners of %q", gen)
	}
	o.L.mu.Lock()
	sb := o.L.sbx[gen]
	o.L.mu.Unlock()
	if sb != nil && !sb.isRevoked() {
		return 1, nil
	}
	path, err := o.L.cfg.NetNS.Path(gen)
	if err != nil {
		return 0, fmt.Errorf("isolated kata: netns path: %w", err)
	}
	_, err = os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("isolated kata: netns path: %w", err)
	}
	return 0, errors.New("isolated kata: child netns still present, listeners unverifiable")
}
