// SPDX-License-Identifier: Apache-2.0

package isolatedteardown

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/containerd/containerd/api/services/tasks/v1"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// HostSysctls reads the host root netns vsock sysctls through procfs (procRoot of the host
// root namespace, normally /proc).
type HostSysctls struct{ ProcRoot string }

// Read implements HostVsockSysctls.
func (h HostSysctls) Read() (string, string, int, error) {
	root := h.ProcRoot
	if root == "" {
		root = "/proc"
	}
	s, err := vsockproof.SnapshotHost(root)
	if err != nil {
		return "", "", 0, err
	}
	g2h, err := strconv.Atoi(strings.TrimSpace(s.G2HFallback))
	if err != nil {
		return "", "", 0, fmt.Errorf("g2h_fallback %q: %w", s.G2HFallback, err)
	}
	return strings.TrimSpace(s.ChildNSMode), strings.TrimSpace(s.NSMode), g2h, nil
}

// Containerd observes containerd objects through a client; NotFound is (false, nil).
// Namespace is used for snapshot lookups when ctx carries none.
type Containerd struct {
	Client    *containerd.Client
	Namespace string
}

func exists(err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errdefs.IsNotFound(err):
		return false, nil
	}
	return false, err
}

// TaskExists implements ContainerdState. It asks the task service directly, so a
// task left behind without container metadata is still seen.
func (c Containerd) TaskExists(ctx context.Context, ns, id string) (bool, error) {
	_, err := c.Client.TaskService().Get(namespaces.WithNamespace(ctx, ns), &tasks.GetRequest{ContainerID: id})
	return exists(errgrpc.ToNative(err))
}

// ContainerExists implements ContainerdState.
func (c Containerd) ContainerExists(ctx context.Context, ns, id string) (bool, error) {
	_, err := c.Client.ContainerService().Get(namespaces.WithNamespace(ctx, ns), id)
	return exists(err)
}

// SnapshotExists implements ContainerdState, in the namespace carried by ctx or c.Namespace.
func (c Containerd) SnapshotExists(ctx context.Context, snapshotter, key string) (bool, error) {
	if _, ok := namespaces.Namespace(ctx); !ok {
		if c.Namespace == "" {
			return false, fmt.Errorf("snapshot %s: no containerd namespace", key)
		}
		ctx = namespaces.WithNamespace(ctx, c.Namespace)
	}
	_, err := c.Client.SnapshotService(snapshotter).Stat(ctx, key)
	return exists(err)
}
