// SPDX-License-Identifier: Apache-2.0
package app

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/charmbracelet/log"
	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

const manifestVersion = 1

// manifestMinVersion marks an archive that readers of version 1 must not
// import, because they would ignore settings that the VM depends on. Those
// readers ignore min_version, and accept any version but 0.
const manifestMinVersion = 2

// ExportManifest describes the contents of a Nexus backup archive.
type ExportManifest struct {
	Version int `json:"version"`
	// MinVersion is set, with Version 0, when only readers that know this
	// version may import the archive.
	MinVersion int              `json:"min_version,omitempty"`
	VM         ManifestVM       `json:"vm"`
	Drives     []ManifestDrive  `json:"drives,omitempty"`
	Devices    []ManifestDevice `json:"devices,omitempty"`
}

type ManifestVM struct {
	Name             string            `json:"name"`
	Tags             []string          `json:"tags,omitempty"`
	Image            string            `json:"image"`
	Runtime          string            `json:"runtime"`
	RootSize         string            `json:"root_size,omitempty"`
	Cores            int               `json:"cores,omitempty"`
	MemoryGiB        int               `json:"memory_gib,omitempty"`
	Shell            string            `json:"shell,omitempty"`
	Init             bool              `json:"init,omitempty"`
	NestedContainers bool              `json:"nested_containers,omitempty"`
	NetworkID        string            `json:"network_id,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	Shares           []string          `json:"shares,omitempty"`
	RestartPolicy    string            `json:"restart_policy,omitempty"`
	RestartStrategy  string            `json:"restart_strategy,omitempty"`
	StopGraceSec     int               `json:"stop_grace_sec,omitempty"`
	// RunsAs is only written when a VM is migrated, and only taken from a
	// cluster peer or the local host: another identity may run in an import.
	RunsAs          string              `json:"runs_as,omitempty"`
	RestartMaxTries int                 `json:"restart_max_tries,omitempty"`
	HealthCheck     *domain.HealthCheck `json:"health_check,omitempty"`
	DNS             *ManifestDNS        `json:"dns,omitempty"`
}

type ManifestDNS struct {
	Servers []string `json:"servers,omitempty"`
	Search  []string `json:"search,omitempty"`
}

type ManifestDrive struct {
	Name      string `json:"name"`
	Size      string `json:"size"`
	MountPath string `json:"mount_path"`
	ReadOnly  bool   `json:"read_only,omitempty"`
}

type ManifestDevice struct {
	Name          string `json:"name"`
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path"`
	Permissions   string `json:"permissions"`
	GID           uint32 `json:"gid,omitempty"`
}

// Validate checks that the manifest has all required fields.
func (m *ExportManifest) Validate() error {
	if m.MinVersion > manifestMinVersion {
		return fmt.Errorf("unsupported manifest version %d", m.MinVersion)
	}
	if m.Version < 1 && m.MinVersion < 1 {
		return fmt.Errorf("unsupported manifest version %d", m.Version)
	}
	if m.VM.Name == "" {
		return fmt.Errorf("manifest: vm.name is required")
	}
	if m.VM.Image == "" {
		return fmt.Errorf("manifest: vm.image is required")
	}
	if m.VM.Cores < 0 {
		return fmt.Errorf("manifest: vm.cores must be non-negative: %w", domain.ErrValidation)
	}
	if m.VM.MemoryGiB < 0 {
		return fmt.Errorf("manifest: vm.memory_gib must be non-negative: %w", domain.ErrValidation)
	}
	if m.VM.HealthCheck != nil {
		check, err := m.VM.HealthCheck.Normalize()
		if err != nil {
			return err
		}
		m.VM.HealthCheck = check
	}
	if err := domain.ValidateRestartMaxTries(m.VM.RestartMaxTries); err != nil {
		return err
	}
	if err := domain.ValidateRunsAs(m.VM.RunsAs); err != nil {
		return err
	}
	return domain.ValidateStopGraceSec(m.VM.StopGraceSec)
}

// ExportVM writes a tar.zst archive of the stopped VM and its drives to w.
// If includeDevices is true, device mappings are included in the manifest.
func (s *VMService) ExportVM(ctx context.Context, ref string, includeDevices bool, w io.Writer) error {
	vm, err := s.resolveFor(ctx, ref, capVMLaunch)
	if err != nil {
		return err
	}
	// Nothing may start the VM while it is read; a pending restart waits. The
	// lock is per VM, so a long export holds up no other VM.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	return s.exportVMLocked(ctx, vm.ID, includeDevices, false, w)
}

// exportVMLocked is ExportVM for VM id, whose lock the caller holds.
// keepRunsAs writes the VM's runs_as into the archive, for a migration, which
// must keep it.
func (s *VMService) exportVMLocked(ctx context.Context, id string, includeDevices, keepRunsAs bool, w io.Writer) error {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}

	// Exporting reads the rootfs and drives directly, which is only
	// consistent while the VM is stopped.
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("stop VM before export: %w", domain.ErrInvalidState)
	}

	// Build manifest.
	manifest := ExportManifest{
		Version: manifestVersion,
		VM: ManifestVM{
			Name:             vm.Name,
			Tags:             vm.Tags,
			Image:            vm.Image,
			Runtime:          vm.Runtime,
			Cores:            vm.Cores,
			MemoryGiB:        vm.MemoryGiB,
			Shell:            vm.Shell,
			Init:             vm.Init,
			NestedContainers: vm.NestedContainers,
			NetworkID:        vm.NetworkID,
			Env:              vm.Env,
			Shares:           vm.Shares,
			RestartPolicy:    string(vm.RestartPolicy),
			RestartStrategy:  string(vm.RestartStrategy),
			StopGraceSec:     vm.StopGraceSec,
			RestartMaxTries:  vm.RestartMaxTries,
			HealthCheck:      vm.HealthCheck,
		},
	}
	if keepRunsAs {
		manifest.VM.RunsAs = vm.RunsAs
	}
	if vm.NestedContainers {
		manifest.Version, manifest.MinVersion = 0, manifestMinVersion
	}
	if vm.RootSize > 0 {
		manifest.VM.RootSize = bytesize.Format(uint64(vm.RootSize))
	}
	if vm.DNSConfig != nil {
		manifest.VM.DNS = &ManifestDNS{
			Servers: vm.DNSConfig.Servers,
			Search:  vm.DNSConfig.Search,
		}
	}

	// Drives.
	if s.driveStore != nil {
		drives, err := s.driveStore.GetDrivesByVM(ctx, vm.ID)
		if err != nil {
			return fmt.Errorf("get drives: %w", err)
		}
		if len(drives) > 0 && s.storage == nil {
			return fmt.Errorf("storage backend not configured: %w", domain.ErrValidation)
		}
		for _, d := range drives {
			manifest.Drives = append(manifest.Drives, ManifestDrive{
				Name:      d.Name,
				Size:      bytesize.Format(d.SizeBytes),
				MountPath: d.MountPath,
				ReadOnly:  d.ReadOnlyFor(vm.ID),
			})
		}
	}

	// Devices.
	if includeDevices && s.deviceStore != nil {
		devices, err := s.deviceStore.GetDevicesByVM(ctx, vm.ID)
		if err != nil {
			return fmt.Errorf("get devices: %w", err)
		}
		for _, d := range devices {
			manifest.Devices = append(manifest.Devices, ManifestDevice{
				Name:          d.Name,
				HostPath:      d.HostPath,
				ContainerPath: d.ContainerPath,
				Permissions:   d.Permissions,
				GID:           d.GID,
			})
		}
	}

	// Create tar.zst writer.
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return fmt.Errorf("create zstd writer: %w", err)
	}
	defer zw.Close()
	tw := tar.NewWriter(zw)
	defer tw.Close()

	// Write manifest.json.
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: "manifest.json",
		Mode: 0644,
		Size: int64(len(manifestData)),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(manifestData); err != nil {
		return err
	}

	// Write OCI image.
	var imgBuf bytes.Buffer
	if err := s.runtime.ExportImage(ctx, vm.Image, &imgBuf); err != nil {
		return fmt.Errorf("export image: %w", err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: "image.tar",
		Mode: 0644,
		Size: int64(imgBuf.Len()),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(imgBuf.Bytes()); err != nil {
		return err
	}

	// Write drive btrfs send streams.
	for _, d := range manifest.Drives {
		var driveBuf bytes.Buffer
		if err := s.storage.SendVolume(ctx, d.Name, &driveBuf); err != nil {
			return fmt.Errorf("send drive %s: %w", d.Name, err)
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: "drives/" + d.Name + ".btrfs",
			Mode: 0644,
			Size: int64(driveBuf.Len()),
		}); err != nil {
			return err
		}
		if _, err := tw.Write(driveBuf.Bytes()); err != nil {
			return err
		}
	}

	return nil
}

// ImportResult contains the imported VM and any warnings.
type ImportResult struct {
	VM       *domain.VM
	Warnings []string
}

// ImportVM reads a tar.zst archive from r and recreates the VM, drives, and
// optionally devices. Returns the new VM (state=created, ready to start).
func (s *VMService) ImportVM(ctx context.Context, r io.Reader, strictDevices bool) (*ImportResult, error) {
	zr, err := zstd.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("open zstd reader: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)

	var manifest *ExportManifest
	var imageData []byte
	driveStreams := map[string][]byte{}

	// Read all archive entries.
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}

		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read entry %s: %w", hdr.Name, err)
		}

		switch {
		case hdr.Name == "manifest.json":
			var m ExportManifest
			if err := json.Unmarshal(data, &m); err != nil {
				return nil, fmt.Errorf("parse manifest: %w", err)
			}
			manifest = &m
		case hdr.Name == "image.tar":
			imageData = data
		case strings.HasPrefix(hdr.Name, "drives/") && strings.HasSuffix(hdr.Name, ".btrfs"):
			name := strings.TrimPrefix(hdr.Name, "drives/")
			name = strings.TrimSuffix(name, ".btrfs")
			driveStreams[name] = data
		}
	}

	if manifest == nil {
		return nil, fmt.Errorf("archive missing manifest.json")
	}
	if err := manifest.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if imageData == nil {
		return nil, fmt.Errorf("archive missing image.tar")
	}

	runtime := manifest.VM.Runtime
	if runtime == "" {
		runtime = s.config.DefaultRuntime
	}
	if err := domain.ValidateNestedContainers(runtime, manifest.VM.NestedContainers); err != nil {
		return nil, err
	}

	// Authorize and validate the devices before anything is created.
	principal, remote, pe := s.policyCaller(ctx)
	devices, deviceWarnings, err := s.checkImportDevices(pe, principal, manifest.Devices, strictDevices)
	if err != nil {
		return nil, err
	}

	// Shares that this host doesn't have are skipped, but one that the VM may
	// not have here fails the import before anything is created.
	shareMounts, err := s.hostShareMountsForVM(&domain.VM{Name: manifest.VM.Name, Shares: manifest.VM.Shares})
	if err != nil {
		return nil, err
	}

	// Check name conflicts.
	if _, err := s.store.GetByName(ctx, manifest.VM.Name); err == nil {
		return nil, fmt.Errorf("VM name %q already exists: %w", manifest.VM.Name, domain.ErrAlreadyExists)
	}
	if s.driveStore != nil {
		for _, d := range manifest.Drives {
			if _, err := s.driveStore.GetDriveByName(ctx, d.Name); err == nil {
				return nil, fmt.Errorf("drive name %q already exists: %w", d.Name, domain.ErrAlreadyExists)
			}
		}
	}

	// Parse sizes and check quotas before anything is created.
	var rootSize int64
	if manifest.VM.RootSize != "" {
		rs, err := bytesize.Parse(manifest.VM.RootSize)
		if err != nil {
			return nil, fmt.Errorf("parse root_size %q: %v: %w", manifest.VM.RootSize, err, domain.ErrValidation)
		}
		if err := checkSize("root_size", rs); err != nil {
			return nil, err
		}
		rootSize = int64(rs)
	}

	var owner string
	if remote {
		owner = principal.Subject
	}
	if err := s.authorizeNewVM(ctx, owner, manifest.VM.Tags); err != nil {
		return nil, err
	}
	if err := s.authorizePrivileged(ctx, owner, manifest.VM.Tags, runtime, manifest.VM.Init, manifest.VM.NestedContainers); err != nil {
		return nil, err
	}

	driveSizes := make(map[string]uint64, len(manifest.Drives))
	var driveBytes int64
	for _, d := range manifest.Drives {
		// The name becomes a path in the storage backend.
		if err := nxid.ValidateName(d.Name); err != nil {
			return nil, fmt.Errorf("invalid drive name %q: %v: %w", d.Name, err, domain.ErrValidation)
		}
		size, err := bytesize.Parse(d.Size)
		if pe != nil {
			if err != nil {
				return nil, fmt.Errorf("drive %s needs a size: %v: %w", d.Name, err, domain.ErrValidation)
			}
			// The declared size is the archive's claim; charge at least what it
			// actually carries.
			size = max(size, uint64(len(driveStreams[d.Name])))
		}
		if err := checkSize("drive size", size); err != nil {
			return nil, err
		}
		driveSizes[d.Name] = size
		driveBytes += int64(size)
		if driveBytes > maxSizeBytes {
			return nil, fmt.Errorf("drives are too large in total: %w", domain.ErrValidation)
		}
	}

	quota, limits, err := s.reserveVM(ctx, pe, principal, owner,
		domain.CreateVMParams{Tags: manifest.VM.Tags, Cores: manifest.VM.Cores, MemoryGiB: manifest.VM.MemoryGiB, RootSize: rootSize}, driveBytes)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	// Import OCI image.
	if _, err := s.runtime.ImportImage(ctx, bytes.NewReader(imageData)); err != nil {
		return nil, fmt.Errorf("import image: %w", err)
	}

	// Track created resources for rollback on failure.
	var createdDrives []string
	cleanup := func() {
		for _, name := range createdDrives {
			s.storage.DeleteVolume(context.WithoutCancel(ctx), name) //nolint:errcheck // best-effort rollback
		}
	}

	// Receive drives.
	if len(manifest.Drives) > 0 && s.storage == nil {
		return nil, fmt.Errorf("storage backend not configured for archive drives: %w", domain.ErrValidation)
	}
	for _, d := range manifest.Drives {
		stream, ok := driveStreams[d.Name]
		if !ok {
			cleanup()
			return nil, fmt.Errorf("archive missing drive stream for %s", d.Name)
		}
		if err := s.storage.ReceiveVolume(ctx, d.Name, bytes.NewReader(stream), driveSizes[d.Name]); err != nil {
			cleanup()
			return nil, fmt.Errorf("receive drive %s: %w", d.Name, err)
		}
		createdDrives = append(createdDrives, d.Name)
		if err := s.storage.SetVolumeQuota(ctx, d.Name, driveSizes[d.Name]); err != nil {
			cleanup()
			return nil, fmt.Errorf("limit drive %s: %w", d.Name, err)
		}
	}

	// Create VM record.
	restartPolicy := domain.RestartPolicy(manifest.VM.RestartPolicy)
	if !domain.ValidRestartPolicy(restartPolicy) {
		restartPolicy = domain.RestartPolicyNone
	}
	restartStrategy := domain.RestartStrategy(manifest.VM.RestartStrategy)
	if !domain.ValidRestartStrategy(restartStrategy) {
		restartStrategy = domain.RestartStrategyBackoff
	}
	vm := &domain.VM{
		ID:               nxid.New(),
		NodeID:           s.nodeID(),
		Owner:            owner,
		Name:             manifest.VM.Name,
		Tags:             manifest.VM.Tags,
		State:            domain.VMStateCreated,
		Image:            manifest.VM.Image,
		Runtime:          runtime,
		RootSize:         rootSize,
		Cores:            manifest.VM.Cores,
		MemoryGiB:        manifest.VM.MemoryGiB,
		Shell:            manifest.VM.Shell,
		Init:             manifest.VM.Init,
		NestedContainers: manifest.VM.NestedContainers,
		NetworkID:        manifest.VM.NetworkID,
		Env:              manifest.VM.Env,
		Shares:           manifest.VM.Shares,
		RestartPolicy:    restartPolicy,
		RestartStrategy:  restartStrategy,
		StopGraceSec:     manifest.VM.StopGraceSec,
		RestartMaxTries:  manifest.VM.RestartMaxTries,
		RunsAs:           importedRunsAs(principal, remote, manifest.VM.RunsAs),
		HealthCheck:      manifest.VM.HealthCheck,
		CreatedAt:        time.Now().UTC(),
	}
	vm.IdleTimeoutSec, vm.MaxDurationSec = clampTimeouts(limits, 0, 0)
	vm.StoppedTTLSec = s.clampStoppedTTL(pe != nil, limits, 0, vm.IdleTimeoutSec, vm.MaxDurationSec)
	if manifest.VM.DNS != nil {
		vm.DNSConfig = &domain.DNSConfig{
			Servers: manifest.VM.DNS.Servers,
			Search:  manifest.VM.DNS.Search,
		}
	}

	// Network setup.
	var netSetupOpts []domain.SetupOpt
	if vm.NetworkID != "" && s.netStore != nil {
		if targetNet, err := s.netStore.ResolveNetwork(ctx, vm.NetworkID); err == nil {
			vm.NetworkID = targetNet.ID
			netSetupOpts = append(netSetupOpts, domain.WithNetwork(targetNet.ID, targetNet.BridgeName, targetNet.CIDR))
		}
	}
	netInfo, err := s.network.Setup(ctx, vm.ID, netSetupOpts...)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("network setup: %w", err)
	}
	vm.IP = netInfo.IP
	vm.Gateway = netInfo.Gateway
	vm.NetNSPath = netInfo.NetNSPath

	// Persist the VM and its drives together with releasing the reservation.
	var driveIDs, deviceIDs []string
	// removeRecords undoes the store writes. Rows that reference the VM go first.
	removeRecords := func() {
		ctx := context.WithoutCancel(ctx)
		for _, id := range deviceIDs {
			s.deviceStore.DeleteDevice(ctx, id) //nolint:errcheck // best-effort rollback
		}
		for _, id := range driveIDs {
			s.driveStore.DeleteDrive(ctx, id) //nolint:errcheck // best-effort rollback
		}
		s.store.Delete(ctx, vm.ID) //nolint:errcheck // best-effort rollback
	}
	err = quota.commit(func() error {
		if err := s.store.Create(ctx, vm); err != nil {
			return fmt.Errorf("create VM record: %w", err)
		}
		if s.driveStore == nil {
			return nil
		}
		for _, d := range manifest.Drives {
			drive := &domain.Drive{
				ID:          nxid.New(),
				NodeID:      s.nodeID(),
				Owner:       owner,
				Name:        d.Name,
				SizeBytes:   driveSizes[d.Name],
				MountPath:   d.MountPath,
				Attachments: []domain.DriveAttachment{{VMID: vm.ID, ReadOnly: d.ReadOnly}},
				CreatedAt:   time.Now().UTC(),
			}
			if err := s.driveStore.CreateDrive(ctx, drive); err != nil {
				removeRecords()
				return fmt.Errorf("create drive record %s: %w", d.Name, err)
			}
			driveIDs = append(driveIDs, drive.ID)
		}
		return nil
	})
	if err != nil {
		s.network.Teardown(ctx, vm.ID) //nolint:errcheck
		cleanup()
		return nil, err
	}
	// The imported VM is this node's, held before anything can start it.
	if err := s.holdNewVM(ctx, vm.ID); err != nil {
		log.Warn("write ownership hold of imported vm", "id", vm.ID, "err", err)
	}

	// Handle devices.
	result := &ImportResult{VM: vm, Warnings: deviceWarnings}
	if s.deviceStore != nil {
		for _, d := range devices {
			device := &domain.Device{
				ID:            nxid.New(),
				Name:          d.Name,
				HostPath:      d.HostPath,
				ContainerPath: d.ContainerPath,
				Permissions:   d.Permissions,
				GID:           d.GID,
				VMID:          vm.ID,
				CreatedAt:     time.Now().UTC(),
			}
			if err := s.deviceStore.CreateDevice(ctx, device); err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("device %s: %v", d.Name, err))
			} else {
				deviceIDs = append(deviceIDs, device.ID)
			}
		}
	}

	// Create containerd container (so VM is ready to start).
	var createOpts []domain.CreateOpt
	if vm.NetNSPath != "" {
		createOpts = append(createOpts, domain.WithNetNS(vm.NetNSPath))
	}
	if vm.NestedContainers {
		createOpts = append(createOpts, domain.WithNestedContainers())
	}
	if vm.RootSize > 0 {
		createOpts = append(createOpts, domain.WithRootSize(vm.RootSize))
	}

	// Wire up drives as mounts.
	if s.driveStore != nil && s.storage != nil {
		drives, _ := s.driveStore.GetDrivesByVM(ctx, vm.ID)
		var mounts []domain.Mount
		for _, d := range drives {
			mounts = append(mounts, domain.Mount{
				HostPath:      s.storage.VolumePath(d.Name),
				ContainerPath: d.MountPath,
				ReadOnly:      d.ReadOnlyFor(vm.ID),
			})
		}
		if len(mounts) > 0 {
			createOpts = append(createOpts, domain.WithMounts(mounts))
		}
	}
	if len(shareMounts) > 0 {
		createOpts = append(createOpts, domain.WithMounts(shareMounts))
	}

	// Wire up devices.
	if s.deviceStore != nil {
		devices, _ := s.deviceStore.GetDevicesByVM(ctx, vm.ID)
		var devInfos []domain.DeviceInfo
		for _, d := range devices {
			devInfos = append(devInfos, domain.DeviceInfo{
				HostPath:      d.HostPath,
				ContainerPath: d.ContainerPath,
				Permissions:   d.Permissions,
				GID:           d.GID,
			})
		}
		if len(devInfos) > 0 {
			createOpts = append(createOpts, domain.WithDevices(devInfos))
		}
	}

	// DNS resolv.conf.
	if vm.Gateway != "" {
		if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
			log.Warn("ensure dns gateway for import", "gateway", vm.Gateway, "err", err)
		}
	}
	resolvPath, err := s.dns.GenerateResolvConf(vm.ID, vm.Gateway, vm.DNSConfig)
	if err != nil {
		log.Warn("generate resolv.conf for import", "err", err)
	} else {
		createOpts = append(createOpts, domain.WithResolvConf(resolvPath))
	}
	if vm.IP != "" {
		s.dns.AddRecord(ctx, vm.Name, vm.IP) //nolint:errcheck
	}

	if len(vm.Env) > 0 {
		envSlice := make([]string, 0, len(vm.Env))
		for k, v := range vm.Env {
			envSlice = append(envSlice, k+"="+v)
		}
		createOpts = append(createOpts, domain.WithEnv(envSlice))
	}

	if err := s.runtime.Create(ctx, vm.ID, vm.Image, vm.Runtime, createOpts...); err != nil {
		removeRecords()
		s.network.Teardown(ctx, vm.ID) //nolint:errcheck
		cleanup()
		return nil, fmt.Errorf("create container: %w", err)
	}
	s.syncVM(ctx, vm)
	result.VM = s.visible(ctx, vm)

	return result, nil
}

// checkImportDevices authorizes and validates the manifest's devices. It returns
// the ones present on this host, with a warning for each missing one; a missing
// device is an error when strict.
func (s *VMService) checkImportDevices(pe *auth.PolicyEngine, p auth.Principal, devices []ManifestDevice, strict bool) ([]domain.CreateDeviceParams, []string, error) {
	if len(devices) == 0 {
		return nil, nil, nil
	}
	if pe != nil {
		if ok, _ := pe.CheckCapability(p, "device:attach"); !ok {
			return nil, nil, fmt.Errorf("importing devices needs device:attach: %w", domain.ErrForbidden)
		}
	}

	all := make([]domain.CreateDeviceParams, 0, len(devices))
	for _, d := range devices {
		params, err := normalizeDevice(domain.CreateDeviceParams{
			Name: d.Name, HostPath: d.HostPath, ContainerPath: d.ContainerPath,
			Permissions: d.Permissions, GID: d.GID,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("device %q: %w", d.Name, err)
		}
		all = append(all, params)
	}

	if pe != nil {
		limits, matched := pe.EffectiveLimits(p)
		for _, d := range all {
			if !matched || (!limits.GPU && isGPUDevicePath(d.HostPath)) {
				return nil, nil, fmt.Errorf("gpu access denied by policy: %w", domain.ErrForbidden)
			}
		}
	}

	var present []domain.CreateDeviceParams
	var warnings []string
	for _, d := range all {
		var found bool
		if domain.IsCDIDevice(d.HostPath) {
			found = s.cdiPresent(d.HostPath)
		} else {
			var err error
			if found, err = statDevice(d.HostPath); found && err != nil {
				return nil, nil, fmt.Errorf("device %q: %w", d.Name, err)
			}
		}
		if found {
			present = append(present, d)
			continue
		}
		msg := fmt.Sprintf("device %s: host_path %s not found", d.Name, d.HostPath)
		if strict {
			return nil, nil, fmt.Errorf("%s: %w", msg, domain.ErrValidation)
		}
		warnings = append(warnings, msg)
	}
	return present, warnings, nil
}

// importedRunsAs is the runs_as an import keeps: only one that a migration sent,
// which comes from a cluster peer (or the local host).
func importedRunsAs(p auth.Principal, remote bool, runsAs string) string {
	if remote && !auth.RunsAsExempt(p) {
		return ""
	}
	return runsAs
}
