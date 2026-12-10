// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestSelectNFSTransport(t *testing.T) {
	t.Parallel()
	base := NFSMountSpec{
		Name:       "shared-models",
		Server:     "10.10.0.1",
		ExportPath: "/srv/models",
		MountPoint: "/mnt/nexus/models",
		ReadOnly:   true,
	}

	proto, port, opts, err := SelectNFSTransport(base, true)
	if err != nil {
		t.Fatalf("auto+healthy: %v", err)
	}
	if proto != "rdma" || port != 20049 || !strings.Contains(opts, "ro,vers=4.2,proto=rdma,port=20049") {
		t.Fatalf("unexpected rdma result: proto=%s port=%d opts=%s", proto, port, opts)
	}

	proto, port, opts, err = SelectNFSTransport(base, false)
	if err != nil {
		t.Fatalf("auto+unhealthy fallback: %v", err)
	}
	if proto != "tcp" || port != 2049 || !strings.Contains(opts, "ro,vers=4.2,proto=tcp,port=2049") {
		t.Fatalf("unexpected tcp fallback: proto=%s port=%d opts=%s", proto, port, opts)
	}

	strictRDMA := base
	strictRDMA.Transport = NFSTransportRDMA
	if _, _, _, err := SelectNFSTransport(strictRDMA, false); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation when rdma required but unhealthy, got: %v", err)
	}

	tcpOverride := base
	tcpOverride.Transport = NFSTransportTCP
	tcpOverride.Port = 12049
	tcpOverride.ReadOnly = false
	proto, port, opts, err = SelectNFSTransport(tcpOverride, true)
	if err != nil || proto != "tcp" || port != 12049 || !strings.HasPrefix(opts, "rw,") {
		t.Fatalf("unexpected explicit tcp result: proto=%s port=%d opts=%s err=%v", proto, port, opts, err)
	}
}
