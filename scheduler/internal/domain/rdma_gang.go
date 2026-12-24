// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// DefaultRDMABootstrapPort is the default RDMA bootstrap TCP port across ranks.
	DefaultRDMABootstrapPort = 18515
	// DefaultRDMAControlPort is the default RDMA control port across ranks.
	DefaultRDMAControlPort = 18516
	// DefaultRDMAServeHost is the default bind host on rank 0.
	DefaultRDMAServeHost = "0.0.0.0"
	// DefaultRDMAServePort is the default API port served by rank 0 only.
	DefaultRDMAServePort = 8080
)

// RDMARankAssignment describes one machine's rank, declared memory claim, link IP, and
// stable RDMA device identity within a multi-node RDMA gang.
type RDMARankAssignment struct {
	Rank           int    `json:"rank"`
	Machine        string `json:"machine"`
	MemoryClaimGiB int    `json:"memory_claim_gib"`
	LinkAddress    string `json:"link_address"`
	RDMAPCIAddr    string `json:"rdma_pci_addr,omitempty"`
	RDMANodeGUID   string `json:"rdma_node_guid,omitempty"`
	IBDevOverride  string `json:"ibdev_override,omitempty"`
}

// RDMAGangSpec defines a distributed tensor-parallel RDMA serving deployment across nodes.
type RDMAGangSpec struct {
	ID                 string               `json:"id"`
	Image              string               `json:"image"`
	RequireDigest      bool                 `json:"require_digest,omitempty"`
	WorldSize          int                  `json:"world_size"`
	ControlToken       string               `json:"control_token,omitempty"`
	BootstrapPort      int                  `json:"bootstrap_port,omitempty"`
	ControlPort        int                  `json:"control_port,omitempty"`
	ServeHost          string               `json:"serve_host,omitempty"`
	ServePort          int                  `json:"serve_port,omitempty"`
	ServedModelName    string               `json:"served_model_name,omitempty"`
	ModelPath          string               `json:"model_path"`
	MTPModelPath       string               `json:"mtp_model_path,omitempty"`
	MMProjPath         string               `json:"mmproj_path,omitempty"`
	DraftTokens        int                  `json:"draft_tokens,omitempty"`
	Sessions           int                  `json:"sessions,omitempty"`
	MaxPending         int                  `json:"max_pending,omitempty"`
	CacheDiskDir       string               `json:"cache_disk_dir,omitempty"`
	CacheDiskBytes     int64                `json:"cache_disk_bytes,omitempty"`
	ModelsHostDir      string               `json:"models_host_dir,omitempty"`
	ContainerModelsDir string               `json:"container_models_dir,omitempty"`
	CommandPrefix      []string             `json:"command_prefix,omitempty"`
	ExtraEnv           []string             `json:"extra_env,omitempty"`
	ExtraArgs          []string             `json:"extra_args,omitempty"`
	StopTimeout        time.Duration        `json:"stop_timeout,omitempty"`
	Ranks              []RDMARankAssignment `json:"ranks"`
}

// Validate checks structural invariants of an RDMAGangSpec before gang scheduling or launch.
func (g RDMAGangSpec) Validate() error {
	if strings.TrimSpace(g.ID) == "" {
		return fmt.Errorf("rdma gang id is required: %w", rootdomain.ErrValidation)
	}
	if strings.TrimSpace(g.Image) == "" {
		return fmt.Errorf("rdma gang image is required: %w", rootdomain.ErrValidation)
	}
	if g.RequireDigest {
		if err := rootdomain.ValidateDigestRef(g.Image); err != nil {
			return err
		}
	}
	if strings.TrimSpace(g.ModelPath) == "" {
		return fmt.Errorf("rdma gang model_path is required: %w", rootdomain.ErrValidation)
	}
	if g.WorldSize < 2 {
		return fmt.Errorf("rdma gang world_size (%d) must be at least 2: %w", g.WorldSize, rootdomain.ErrValidation)
	}
	if len(g.Ranks) != g.WorldSize {
		return fmt.Errorf("rdma gang ranks length (%d) must equal world_size (%d): %w", len(g.Ranks), g.WorldSize, rootdomain.ErrValidation)
	}

	seenRank := make([]bool, g.WorldSize)
	seenMachine := make(map[string]bool, g.WorldSize)
	var rank0Addr string
	for _, r := range g.Ranks {
		if r.Rank < 0 || r.Rank >= g.WorldSize {
			return fmt.Errorf("rank %d out of range [0,%d): %w", r.Rank, g.WorldSize, rootdomain.ErrValidation)
		}
		if seenRank[r.Rank] {
			return fmt.Errorf("duplicate rank %d: %w", r.Rank, rootdomain.ErrValidation)
		}
		seenRank[r.Rank] = true
		if strings.TrimSpace(r.Machine) == "" {
			return fmt.Errorf("rank %d machine is required: %w", r.Rank, rootdomain.ErrValidation)
		}
		if seenMachine[r.Machine] {
			return fmt.Errorf("duplicate machine %q across ranks: %w", r.Machine, rootdomain.ErrValidation)
		}
		seenMachine[r.Machine] = true
		if r.MemoryClaimGiB <= 0 {
			return fmt.Errorf("rank %d memory_claim_gib must be positive: %w", r.Rank, rootdomain.ErrValidation)
		}
		if r.Rank == 0 {
			rank0Addr = strings.TrimSpace(r.LinkAddress)
		}
	}
	if rank0Addr == "" {
		return fmt.Errorf("rank 0 link_address is required for TP bootstrap: %w", rootdomain.ErrValidation)
	}
	return nil
}

// RankAssignment returns the RDMARankAssignment for rank, or an error if absent.
func (g RDMAGangSpec) RankAssignment(rank int) (RDMARankAssignment, error) {
	for _, r := range g.Ranks {
		if r.Rank == rank {
			return r, nil
		}
	}
	return RDMARankAssignment{}, fmt.Errorf("rank %d not found in gang %q: %w", rank, g.ID, rootdomain.ErrValidation)
}

// BootstrapPortOrDefault returns BootstrapPort or DefaultRDMABootstrapPort.
func (g RDMAGangSpec) BootstrapPortOrDefault() int {
	if g.BootstrapPort > 0 {
		return g.BootstrapPort
	}
	return DefaultRDMABootstrapPort
}

// ControlPortOrDefault returns ControlPort or DefaultRDMAControlPort.
func (g RDMAGangSpec) ControlPortOrDefault() int {
	if g.ControlPort > 0 {
		return g.ControlPort
	}
	return DefaultRDMAControlPort
}

// ServeHostOrDefault returns ServeHost or DefaultRDMAServeHost.
func (g RDMAGangSpec) ServeHostOrDefault() string {
	if strings.TrimSpace(g.ServeHost) != "" {
		return g.ServeHost
	}
	return DefaultRDMAServeHost
}

// ServePortOrDefault returns ServePort or DefaultRDMAServePort.
func (g RDMAGangSpec) ServePortOrDefault() int {
	if g.ServePort > 0 {
		return g.ServePort
	}
	return DefaultRDMAServePort
}

// RankWorkloadID returns the container workload ID for a rank in the gang.
func RankWorkloadID(gangID string, rank int) string {
	return fmt.Sprintf("%s-r%d", gangID, rank)
}

// BuildRDMARankWorkloadSpec constructs a Podman WorkloadSpec for one RDMA TP rank, stably
// resolving its uverbs HCA via HostInventory without implicitly granting NPU devices, setting
// swap=0 memory limits, unlimited memlock, host networking, and rank-specific serving flags.
func BuildRDMARankWorkloadSpec(gang RDMAGangSpec, rank int, inv rootdomain.HostInventory) (rootdomain.WorkloadSpec, error) {
	if err := gang.Validate(); err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	assign, err := gang.RankAssignment(rank)
	if err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	rank0, err := gang.RankAssignment(0)
	if err != nil {
		return rootdomain.WorkloadSpec{}, err
	}

	gpus := inv.Devices[rootdomain.DeviceClassGPU]
	if len(gpus) == 0 {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("rank %d (%s) requires host gpu devices: %w", rank, assign.Machine, rootdomain.ErrValidation)
	}
	rdmaDev, err := inv.ResolveRDMADevice(rootdomain.RDMADeviceSelector{
		PCIAddr:  assign.RDMAPCIAddr,
		NodeGUID: assign.RDMANodeGUID,
		IBDev:    assign.IBDevOverride,
	})
	if err != nil {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("rank %d (%s): %w", rank, assign.Machine, err)
	}

	devices := make([]rootdomain.WorkloadDevice, 0, len(gpus)+2)
	for _, g := range gpus {
		devices = append(devices, rootdomain.WorkloadDevice{
			HostPath:      g.Path,
			ContainerPath: g.Path,
			Permissions:   "rwm",
			Shared:        true,
		})
	}
	for _, d := range inv.Devices[rootdomain.DeviceClassRDMA] {
		if filepath.Base(d.Path) == "rdma_cm" {
			devices = append(devices, rootdomain.WorkloadDevice{
				HostPath:      d.Path,
				ContainerPath: d.Path,
				Permissions:   "rwm",
				Shared:        true,
			})
			break
		}
	}
	devices = append(devices, rootdomain.WorkloadDevice{
		HostPath:      rdmaDev.Path,
		ContainerPath: rdmaDev.Path,
		Permissions:   "rwm",
		Shared:        true,
	})

	containerModelsDir := strings.TrimSpace(gang.ContainerModelsDir)
	if gang.ModelsHostDir != "" && containerModelsDir == "" {
		containerModelsDir = "/models"
	}
	var mounts []rootdomain.WorkloadMount
	if gang.ModelsHostDir != "" {
		mounts = append(mounts, rootdomain.WorkloadMount{
			Type:     rootdomain.MountBind,
			Source:   gang.ModelsHostDir,
			Target:   containerModelsDir,
			ReadOnly: true,
		})
	}
	if rank == 0 && strings.TrimSpace(gang.CacheDiskDir) != "" {
		mounts = append(mounts, rootdomain.WorkloadMount{
			Type:     rootdomain.MountBind,
			Source:   gang.CacheDiskDir,
			Target:   "/cache",
			ReadOnly: false,
		})
	}

	ibdevName := strings.TrimSpace(assign.IBDevOverride)
	if ibdevName == "" {
		ibdevName = rdmaDev.IBDev
	}

	cmd := buildRDMACommand(gang, rank, rank0.LinkAddress, containerModelsDir, ibdevName)

	spec := rootdomain.WorkloadSpec{
		ID:            RankWorkloadID(gang.ID, rank),
		Runtime:       rootdomain.RuntimePodman,
		Isolation:     rootdomain.IsolationRunc,
		Image:         gang.Image,
		RequireDigest: gang.RequireDigest,
		Command:       cmd,
		Env:           append([]string(nil), gang.ExtraEnv...),
		Mounts:        mounts,
		Devices:       devices,
		Resources: rootdomain.ResourceLimits{
			MemoryBytes:      int64(assign.MemoryClaimGiB) << 30,
			MemlockUnlimited: true,
		},
		Network: rootdomain.NetworkSpec{
			Mode: rootdomain.NetworkHost,
		},
		Labels: map[string]string{
			"nexus.rdma.gang": gang.ID,
			"nexus.rdma.rank": strconv.Itoa(rank),
		},
		StopTimeout: gang.StopTimeout,
		Detached:    true,
	}
	if err := spec.Validate(); err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	return spec, nil
}

func resolveContainerModelArg(containerModelsDir, relOrAbs string) string {
	if containerModelsDir != "" && !strings.HasPrefix(relOrAbs, "/") {
		return path.Join(containerModelsDir, relOrAbs)
	}
	return relOrAbs
}

func buildRDMACommand(gang RDMAGangSpec, rank int, bootstrapHost, containerModelsDir, ibdevName string) []string {
	prefix := gang.CommandPrefix
	if len(prefix) == 0 {
		prefix = []string{"gufo", "serve", "llm"}
	}
	cmd := append([]string(nil), prefix...)
	cmd = append(cmd, "--model", resolveContainerModelArg(containerModelsDir, gang.ModelPath))
	if gang.MTPModelPath != "" {
		cmd = append(cmd, "--speculative", "mtp", "--mtp-model", resolveContainerModelArg(containerModelsDir, gang.MTPModelPath))
	}
	if gang.MMProjPath != "" {
		cmd = append(cmd, "--mmproj", resolveContainerModelArg(containerModelsDir, gang.MMProjPath))
	}
	if gang.DraftTokens > 0 {
		cmd = append(cmd, "--draft-tokens", strconv.Itoa(gang.DraftTokens))
	}
	if gang.Sessions > 0 {
		cmd = append(cmd, "--sessions", strconv.Itoa(gang.Sessions))
	}
	if gang.MaxPending > 0 {
		cmd = append(cmd, "--max-pending", strconv.Itoa(gang.MaxPending))
	}
	cmd = append(cmd,
		"--tp-world-size", strconv.Itoa(gang.WorldSize),
		"--tp-rank", strconv.Itoa(rank),
		"--tp-bootstrap-port", strconv.Itoa(gang.BootstrapPortOrDefault()),
		"--tp-control-port", strconv.Itoa(gang.ControlPortOrDefault()),
	)
	if ibdevName != "" {
		cmd = append(cmd, "--tp-rdma-device", ibdevName)
	}
	if gang.ControlToken != "" {
		cmd = append(cmd, "--tp-control-token", gang.ControlToken)
	}

	if rank == 0 {
		cmd = append(cmd, "--host", gang.ServeHostOrDefault(), "--port", strconv.Itoa(gang.ServePortOrDefault()))
		if gang.ServedModelName != "" {
			cmd = append(cmd, "--served-model-name", gang.ServedModelName)
		}
		if strings.TrimSpace(gang.CacheDiskDir) != "" {
			cmd = append(cmd, "--cache-disk", "/cache")
			if gang.CacheDiskBytes > 0 {
				cmd = append(cmd, "--cache-disk-bytes", strconv.FormatInt(gang.CacheDiskBytes, 10))
			}
		}
	} else {
		cmd = append(cmd, "--tp-bootstrap-host", bootstrapHost)
	}

	if len(gang.ExtraArgs) > 0 {
		cmd = append(cmd, gang.ExtraArgs...)
	}
	return slices.Clip(cmd)
}

// CheckCloudBrokerPlacement refuses a gang with a rank assigned to a machine carrying
// TaintCloudBroker (schedules by machine name; machines absent from it are not checked):
// gang ranks always run on the host network, whatever the gang tolerates.
func (g RDMAGangSpec) CheckCloudBrokerPlacement(schedules map[string]NodeScheduleState) error {
	for _, r := range g.Ranks {
		n, ok := schedules[r.Machine]
		if !ok {
			continue
		}
		if admit, why := CloudBrokerAdmits(n, true); !admit {
			return fmt.Errorf("rdma gang %q rank %d on %q: %s: %w: %w", g.ID, r.Rank, r.Machine, why, rootdomain.ErrHostNetworkOnCloudNode, rootdomain.ErrValidation)
		}
		if admit, why := LocalWorkloadsAdmits(n, false); !admit {
			return fmt.Errorf("rdma gang %q rank %d on %q: %s: %w: %w", g.ID, r.Rank, r.Machine, why, rootdomain.ErrLocalWorkloadsDisabled, rootdomain.ErrValidation)
		}
	}
	return nil
}
