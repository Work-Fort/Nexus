// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// NFSTransport selects the NFSv4 wire transport.
type NFSTransport string

const (
	NFSTransportAuto NFSTransport = "auto"
	NFSTransportRDMA NFSTransport = "rdma"
	NFSTransportTCP  NFSTransport = "tcp"
)

// NFSMountSpec configures a cluster-shared NFSv4 mount supporting RDMA and TCP/IP.
type NFSMountSpec struct {
	Name         string       `json:"name"`
	Server       string       `json:"server"`
	ExportPath   string       `json:"export_path"`
	MountPoint   string       `json:"mount_point"`
	Transport    NFSTransport `json:"transport,omitempty"` // auto (default), rdma, tcp
	Port         int          `json:"port,omitempty"`      // 20049 for rdma, 2049 for tcp when 0
	ReadOnly     bool         `json:"read_only,omitempty"`
	RDMAIBDev    string       `json:"rdma_ibdev,omitempty"`
	ExtraOptions []string     `json:"extra_options,omitempty"`
}

// NFSMountStatus describes the observed mount state of an NFSMountSpec.
type NFSMountStatus struct {
	Name            string `json:"name"`
	MountPoint      string `json:"mount_point"`
	Mounted         bool   `json:"mounted"`
	ActiveTransport string `json:"active_transport,omitempty"`
	Source          string `json:"source,omitempty"`
	Options         string `json:"options,omitempty"`
	Error           string `json:"error,omitempty"`
}

// Validate checks NFSMountSpec fields before mounting or persisting config.
func (s NFSMountSpec) Validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("nfs mount name is required: %w", ErrValidation)
	}
	if strings.TrimSpace(s.Server) == "" {
		return fmt.Errorf("nfs mount %q server is required: %w", s.Name, ErrValidation)
	}
	if !strings.HasPrefix(s.ExportPath, "/") {
		return fmt.Errorf("nfs mount %q export_path must be absolute: %w", s.Name, ErrValidation)
	}
	if !filepath.IsAbs(s.MountPoint) {
		return fmt.Errorf("nfs mount %q mount_point must be absolute: %w", s.Name, ErrValidation)
	}
	switch s.Transport {
	case "", NFSTransportAuto, NFSTransportRDMA, NFSTransportTCP:
	default:
		return fmt.Errorf("nfs mount %q transport %q must be auto, rdma or tcp: %w", s.Name, s.Transport, ErrValidation)
	}
	if s.Port < 0 || s.Port > 65535 {
		return fmt.Errorf("nfs mount %q port %d out of range: %w", s.Name, s.Port, ErrValidation)
	}
	return nil
}

// SelectNFSTransport resolves wire protocol, port, and mount(8) -o option string for spec.
func SelectNFSTransport(spec NFSMountSpec, rdmaHealthy bool) (proto string, port int, mountOpts string, err error) {
	if err := spec.Validate(); err != nil {
		return "", 0, "", err
	}

	t := spec.Transport
	if t == "" {
		t = NFSTransportAuto
	}

	switch t {
	case NFSTransportRDMA:
		if !rdmaHealthy {
			return "", 0, "", fmt.Errorf("nfs mount %q requested rdma transport but RDMA link/xprtrdma is unavailable: %w", spec.Name, ErrValidation)
		}
		proto = "rdma"
		port = 20049
	case NFSTransportTCP:
		proto = "tcp"
		port = 2049
	case NFSTransportAuto:
		if rdmaHealthy {
			proto = "rdma"
			port = 20049
		} else {
			proto = "tcp"
			port = 2049
		}
	}
	if spec.Port > 0 {
		port = spec.Port
	}

	mode := "rw"
	if spec.ReadOnly {
		mode = "ro"
	}
	opts := []string{
		mode,
		"vers=4.2",
		"proto=" + proto,
		"port=" + strconv.Itoa(port),
		"soft",
		"timeo=600",
		"retrans=2",
	}
	for _, extra := range spec.ExtraOptions {
		if trimmed := strings.TrimSpace(extra); trimmed != "" {
			opts = append(opts, trimmed)
		}
	}
	return proto, port, strings.Join(opts, ","), nil
}
