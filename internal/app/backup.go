// SPDX-License-Identifier: Apache-2.0
package app

import (
	"archive/tar"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/log"
	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/domain"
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
	Name string `json:"name"`
	// DeviceClasses are the hardware classes the VM claims; always written.
	DeviceClasses []domain.DeviceClass `json:"device_classes"`
	// Owner is the VM's owner on the node that wrote the archive. An import
	// keeps it only from a cluster peer, which sends it on a migration; any
	// other importer becomes the owner, as for a new VM.
	Owner            string              `json:"owner,omitempty"`
	Tags             []string            `json:"tags,omitempty"`
	Labels           map[string]string   `json:"labels,omitempty"`
	ProjectID        string              `json:"project_id,omitempty"`
	Endpoints        []domain.VMEndpoint `json:"endpoints,omitempty"`
	User             string              `json:"user,omitempty"`
	AdditionalGIDs   []uint32            `json:"additional_gids,omitempty"`
	AllowRoot        bool                `json:"allow_root,omitempty"`
	AllowRootReason  string              `json:"allow_root_reason,omitempty"`
	Image            string              `json:"image"`
	Runtime          string              `json:"runtime"`
	RootSize         string              `json:"root_size,omitempty"`
	Cores            int                 `json:"cores,omitempty"`
	MemoryMiB        int                 `json:"memory_mib,omitempty"`
	MemoryGiB        int                 `json:"memory_gib,omitempty"` // MemoryMiB rounded up, for older readers; read when memory_mib is absent
	Shell            string              `json:"shell,omitempty"`
	Init             bool                `json:"init,omitempty"`
	NestedContainers bool                `json:"nested_containers,omitempty"`
	NetworkID        string              `json:"network_id,omitempty"`
	Env              map[string]string   `json:"env,omitempty"`
	Shares           []string            `json:"shares,omitempty"`
	RestartPolicy    string              `json:"restart_policy,omitempty"`
	RestartStrategy  string              `json:"restart_strategy,omitempty"`
	StopGraceSec     int                 `json:"stop_grace_sec,omitempty"`
	// RunsAs is only written when a VM is migrated, and only taken from a
	// cluster peer or the local host: another identity may run in an import.
	RunsAs string `json:"runs_as,omitempty"`
	// Creator is kept like RunsAs, so that the VM's creator can still mint
	// exec tokens for it on its new node.
	Creator string `json:"creator,omitempty"`
	// Migrated marks an archive a migration wrote. Like RunsAs it is only
	// taken from a cluster peer or the local host; the importing node then
	// sends vm.moved instead of vm.created.
	Migrated        bool                `json:"migrated,omitempty"`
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
	// Owner and Tags are the drive's own. A migration keeps them; a normal
	// import gives the drive the importer as owner. Export always writes tags,
	// [] for none, so a missing (nil) Tags marks an archive from before drives
	// had tags.
	Owner string   `json:"owner,omitempty"`
	Tags  []string `json:"tags"`
}

type ManifestDevice struct {
	Name          string `json:"name"`
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path"`
	Permissions   string `json:"permissions"`
	GID           uint32 `json:"gid,omitempty"`
	Shared        bool   `json:"shared,omitempty"`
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
	if m.VM.MemoryMiB < 0 {
		return fmt.Errorf("manifest: vm.memory_mib must be non-negative: %w", domain.ErrValidation)
	}
	if m.VM.MemoryGiB < 0 {
		return fmt.Errorf("manifest: vm.memory_gib must be non-negative: %w", domain.ErrValidation)
	}
	// Archives from before memory_mib carry only memory_gib. When both are
	// there, memory_mib is exact and memory_gib its rounded-up copy.
	if m.VM.MemoryMiB == 0 && m.VM.MemoryGiB > 0 {
		mib, err := domain.GiBToMiB(m.VM.MemoryGiB)
		if err != nil {
			return fmt.Errorf("manifest: vm.%w", err)
		}
		m.VM.MemoryMiB = mib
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
	// The archive carries the data of every attached drive.
	if err := s.authorizeVMDrives(ctx, vm.ID, driveVMCaps...); err != nil {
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
func (s *VMService) exportVMLocked(ctx context.Context, id string, includeDevices, keepRunsAs bool, w io.Writer) (retErr error) {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}

	// Exporting reads the rootfs and drives directly, which is only
	// consistent while the VM is stopped.
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("stop VM before export: %w", domain.ErrInvalidState)
	}
	// A credential never leaves this node in an archive.
	if err := s.refuseProtectedVMDrives(ctx, vm.ID, "export"); err != nil {
		return err
	}

	// Build manifest.
	manifest := ExportManifest{
		Version: manifestVersion,
		VM: ManifestVM{
			Name:             vm.Name,
			Owner:            vm.Owner,
			Tags:             vm.Tags,
			Labels:           vm.Labels,
			ProjectID:        vm.ProjectID,
			Endpoints:        vm.Endpoints,
			User:             vm.User,
			AdditionalGIDs:   vm.AdditionalGIDs,
			AllowRoot:        vm.AllowRoot,
			AllowRootReason:  vm.AllowRootReason,
			Image:            vm.Image,
			Runtime:          vm.Runtime,
			Cores:            vm.Cores,
			MemoryMiB:        vm.MemoryMiB,
			MemoryGiB:        domain.MiBToGiBCeil(vm.MemoryMiB),
			DeviceClasses:    append([]domain.DeviceClass{}, vm.DeviceClasses...),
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
		manifest.VM.Creator = vm.Creator
		manifest.VM.Migrated = true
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
		// Cold drives are staged back first and stay hot while sent.
		releaseDrives, err := s.holdDrivesHot(ctx, drives)
		if err != nil {
			return err
		}
		defer releaseDrives()
		for _, d := range drives {
			manifest.Drives = append(manifest.Drives, ManifestDrive{
				Name:      d.Name,
				Size:      bytesize.Format(d.SizeBytes),
				MountPath: d.MountPath,
				ReadOnly:  d.ReadOnlyFor(vm.ID),
				Owner:     d.Owner,
				Tags:      append([]string{}, d.Tags...), // never nil, see ManifestDrive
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
				Shared:        d.Shared,
			})
		}
	}

	// Create tar.zst writer.
	// A failed export must not end with a valid archive trailer, which would
	// make a short archive look complete: on failure nothing more reaches w.
	out := &cutWriter{w: w}
	zw, err := zstd.NewWriter(out)
	if err != nil {
		return fmt.Errorf("create zstd writer: %w", err)
	}
	defer func() {
		if retErr != nil {
			out.cut.Store(true)
		}
		_ = zw.Close() // releases the encoder; a no-op after the close below
	}()
	tw := tar.NewWriter(zw)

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

	// Write the OCI image, then each drive's btrfs send stream. A tar entry
	// needs its size before its data, and neither stream's size is known in
	// advance, so each is spooled to a file and copied into the archive from
	// there: memory use stays bounded whatever the image or drive size.
	if err := s.writeSpooledEntry(tw, "image.tar", func(w io.Writer) error {
		if err := s.runtime.ExportImage(ctx, vm.Image, w); err != nil {
			return fmt.Errorf("export image: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, d := range manifest.Drives {
		if err := s.writeSpooledEntry(tw, "drives/"+d.Name+".btrfs", func(w io.Writer) error {
			if err := s.storage.SendVolume(ctx, d.Name, w); err != nil {
				return fmt.Errorf("send drive %s: %w", d.Name, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}

	// Close explicitly so an error writing the archive's end is reported.
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// cutWriter passes writes to w until cut, and then refuses them. cut is atomic:
// the zstd encoder writes from its own goroutine.
type cutWriter struct {
	w   io.Writer
	cut atomic.Bool
}

func (c *cutWriter) Write(p []byte) (int, error) {
	if c.cut.Load() {
		return 0, io.ErrClosedPipe
	}
	return c.w.Write(p)
}

// writeSpooledEntry writes the stream produce writes as the tar entry name,
// spooling it to a file in the spool directory first.
func (s *VMService) writeSpooledEntry(tw *tar.Writer, name string, produce func(io.Writer) error) error {
	f, err := os.CreateTemp(s.spoolDir(), "export-*.spool")
	if err != nil {
		return fmt.Errorf("spool %s: %w", name, err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if err := produce(f); err != nil {
		return err
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("spool %s: %w", name, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("spool %s: %w", name, err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: size}); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, size); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

// spoolDir is where export spools its streams; os.TempDir when unset.
func (s *VMService) spoolDir() string {
	if s.config.SpoolDir != "" {
		return s.config.SpoolDir
	}
	return os.TempDir()
}

// ImportResult contains the imported VM and any warnings.
type ImportResult struct {
	VM       *domain.VM
	Warnings []string
	// Moved is set when the archive came from a migration (see
	// ManifestVM.Migrated): the VM moved here rather than being created.
	Moved bool
}

// ImportVM reads a tar.zst archive from r and recreates the VM, drives, and
// optionally devices. Returns the new VM (state=created, ready to start).
func (s *VMService) ImportVM(ctx context.Context, r io.Reader, strictDevices bool) (*ImportResult, error) {
	// One decoder goroutine and low-memory mode keep the decoder's buffers
	// small; entries are read as streams, never held whole.
	zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
	if err != nil {
		return nil, fmt.Errorf("open zstd reader: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)

	// The manifest is the archive's first entry, so everything can be checked
	// before the image and drives that follow it are read.
	hdr, err := tr.Next()
	if err == io.EOF {
		return nil, fmt.Errorf("archive missing manifest.json: %w", domain.ErrValidation)
	}
	if err != nil {
		return nil, fmt.Errorf("read tar: %w", err)
	}
	if hdr.Name != "manifest.json" {
		return nil, fmt.Errorf("archive must start with manifest.json, found %s: %w", hdr.Name, domain.ErrValidation)
	}
	manifestData, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if len(manifestData) > maxManifestBytes {
		return nil, fmt.Errorf("manifest.json is larger than %d bytes: %w", maxManifestBytes, domain.ErrValidation)
	}
	manifest := &ExportManifest{}
	if err := json.Unmarshal(manifestData, manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}

	runtime := manifest.VM.Runtime
	if runtime == "" {
		runtime = s.config.DefaultRuntime
	}
	if err := domain.ValidateNestedContainers(runtime, manifest.VM.NestedContainers); err != nil {
		return nil, err
	}
	if err := domain.ValidateMemoryForRuntime(runtime, manifest.VM.MemoryMiB); err != nil {
		return nil, err
	}

	// Authorize and validate the devices before anything is created.
	principal, remote, pe := s.policyCaller(ctx)
	importClasses, err := normalizeVMDeviceClasses(manifest.VM.DeviceClasses)
	if err != nil {
		return nil, err
	}
	devices, deviceWarnings, err := s.checkImportDevices(pe, principal,
		importedOwner(principal, remote, manifest.VM.Owner), manifest.VM.Tags, manifest.Devices, strictDevices, importClasses...)
	if err != nil {
		return nil, err
	}
	{
		mapped := make([]*domain.Device, 0, len(devices))
		for _, d := range devices {
			mapped = append(mapped, &domain.Device{HostPath: d.HostPath, Shared: d.Shared})
		}
		if err := validateVMHardware(runtime, manifest.VM.MemoryMiB, importClasses, mapped); err != nil {
			return nil, err
		}
		if _, err := s.resolveVMDeviceClasses(ctx, &domain.VM{Name: manifest.VM.Name, DeviceClasses: importClasses}); err != nil {
			return nil, err
		}
	}

	// Shares that this host doesn't have are skipped, but one that the VM may
	// not have here, or that the caller may not attach, fails the import
	// before anything is created.
	if err := s.checkShareAttach(importShareAccess(pe, principal, remote, manifest.VM.Owner), manifest.VM.Shares); err != nil {
		return nil, err
	}
	// The imported VM's owner must be allowed its restricted shares, whoever
	// imports it (enforce only).
	owner := importedOwner(principal, remote, manifest.VM.Owner)
	if err := s.checkResultingOwnerShares(owner, manifest.VM.Shares); err != nil {
		return nil, err
	}
	// A cordoned, draining or tainted node refuses the VM before anything is
	// created (a migration picks a target that admits it).
	if err := s.checkNodeAdmits(manifest.VM.Tags); err != nil {
		return nil, err
	}
	shareMounts, err := s.hostShareMountsForVM(ctx, &domain.VM{Name: manifest.VM.Name, Owner: owner, Shares: manifest.VM.Shares})
	if err != nil {
		return nil, err
	}

	// Check name conflicts.
	if _, err := s.store.GetByName(ctx, manifest.VM.Name); err == nil {
		return nil, fmt.Errorf("VM name %q already exists: %w", manifest.VM.Name, domain.ErrAlreadyExists)
	}
	for _, d := range manifest.Drives {
		if err := domain.CheckNotSecretsPath(fmt.Sprintf("drive %q mount_path", d.Name), d.MountPath); err != nil {
			return nil, err
		}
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

	if err := domain.ValidateLabels(manifest.VM.Labels); err != nil {
		return nil, err
	}
	if err := domain.ValidateProjectID(manifest.VM.ProjectID); err != nil {
		return nil, err
	}
	if err := domain.ValidateEndpoints(manifest.VM.Endpoints); err != nil {
		return nil, err
	}
	cu, err := domain.ContainerUser{
		User: manifest.VM.User, AdditionalGIDs: manifest.VM.AdditionalGIDs,
		AllowRoot: manifest.VM.AllowRoot, AllowRootReason: manifest.VM.AllowRootReason,
	}.Normalize()
	if err != nil {
		return nil, err
	}
	if err := s.authorizeNewVM(ctx, owner, manifest.VM.Tags); err != nil {
		return nil, err
	}
	if err := s.authorizePrivileged(ctx, owner, manifest.VM.Tags, runtime, manifest.VM.Init, manifest.VM.NestedContainers); err != nil {
		return nil, err
	}
	if err := s.authorizeHealthCommand(ctx, manifest.VM.Name, owner, manifest.VM.Tags, manifest.VM.HealthCheck); err != nil {
		return nil, err
	}
	// As on create: an imported manifest must not name a cached private image
	// outside the caller's image_scope.
	if err := s.mayRunImage(principal, remote, pe, manifest.VM.Image); err != nil {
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
		if pe.Bound() {
			if err != nil {
				return nil, fmt.Errorf("drive %s needs a size: %v: %w", d.Name, err, domain.ErrValidation)
			}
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
	driveOwners, driveTags, err := s.importedDriveOwners(ctx, principal, remote, owner, manifest)
	if err != nil {
		return nil, err
	}

	quota, limits, err := s.reserveVM(ctx, pe, principal, owner,
		domain.CreateVMParams{Tags: manifest.VM.Tags, Cores: manifest.VM.Cores, MemoryMiB: manifest.VM.MemoryMiB, RootSize: rootSize, AllowRoot: cu.AllowRoot}, driveBytes)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	if len(manifest.Drives) > 0 && s.storage == nil {
		return nil, fmt.Errorf("storage backend not configured for archive drives: %w", domain.ErrValidation)
	}
	// A policy-bound import is charged at least what a drive's stream
	// carries: when an entry turns out larger than the drive's declared size,
	// the reservation grows to it, or the import fails if that is over quota.
	vmParams := domain.CreateVMParams{Tags: manifest.VM.Tags, Cores: manifest.VM.Cores, MemoryMiB: manifest.VM.MemoryMiB, RootSize: rootSize}
	charge := func(name string, streamSize int64) error {
		if !pe.Bound() || streamSize <= 0 || uint64(streamSize) <= driveSizes[name] {
			return nil
		}
		if err := checkSize("drive stream", uint64(streamSize)); err != nil {
			return err
		}
		extra := streamSize - int64(driveSizes[name])
		if driveBytes+extra > maxSizeBytes {
			return fmt.Errorf("drives are too large in total: %w", domain.ErrValidation)
		}
		if err := s.growStorage(ctx, quota, pe, principal, vmParams, driveBytes, extra); err != nil {
			return err
		}
		driveBytes += extra
		driveSizes[name] = uint64(streamSize)
		return nil
	}
	createdDrives, err := s.receiveArchiveEntries(ctx, tr, zr, manifest, driveSizes, charge)
	// cleanup deletes the received volumes when the import fails later on.
	cleanup := func() {
		for _, name := range createdDrives {
			s.storage.DeleteVolume(context.WithoutCancel(ctx), name) //nolint:errcheck // best-effort rollback
		}
	}
	if err != nil {
		cleanup()
		return nil, err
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
		Labels:           copyLabels(manifest.VM.Labels),
		ProjectID:        manifest.VM.ProjectID,
		Endpoints:        domain.CopyEndpoints(manifest.VM.Endpoints),
		User:             cu.User,
		AdditionalGIDs:   cu.AdditionalGIDs,
		AllowRoot:        cu.AllowRoot,
		AllowRootReason:  cu.AllowRootReason,
		State:            domain.VMStateCreated,
		Image:            manifest.VM.Image,
		Runtime:          runtime,
		RootSize:         rootSize,
		Cores:            manifest.VM.Cores,
		MemoryMiB:        manifest.VM.MemoryMiB,
		DeviceClasses:    importClasses,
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
		Creator:          importedCreator(ctx, principal, remote, manifest.VM.Creator),
		HealthCheck:      manifest.VM.HealthCheck,
		CreatedAt:        time.Now().UTC(),
	}
	vm.IdleTimeoutSec, vm.MaxDurationSec = clampTimeouts(limits, 0, 0)
	vm.StoppedTTLSec = s.clampStoppedTTL(pe.Bound(), limits, 0, vm.IdleTimeoutSec, vm.MaxDurationSec)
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
				Owner:       driveOwners[d.Name],
				Tags:        driveTags[d.Name],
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
	if s.driveStore != nil {
		for _, d := range manifest.Drives {
			log.Info("drive created", "name", d.Name, "vm", vm.Name, "owner", driveOwners[d.Name],
				"source", "import", "principal", principalName(ctx))
		}
	}
	// The imported VM is this node's, held before anything can start it.
	if err := s.holdNewVMOrUndo(ctx, vm.ID); err != nil {
		return nil, err
	}

	// Handle devices.
	result := &ImportResult{VM: vm, Warnings: deviceWarnings,
		Moved: manifest.VM.Migrated && (!remote || domain.RunsAsExempt(principal))}
	if s.deviceStore != nil {
		for _, d := range devices {
			device := newDeviceMapping(d)
			device.VMID = vm.ID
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
	devInfos, err := s.vmDeviceInfos(ctx, vm)
	if err != nil {
		return nil, err
	}
	if len(devInfos) > 0 {
		createOpts = append(createOpts, domain.WithDevices(devInfos))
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

	if env := s.containerEnv(vm); len(env) > 0 {
		envSlice := make([]string, 0, len(env))
		for k, v := range env {
			envSlice = append(envSlice, k+"="+v)
		}
		createOpts = append(createOpts, domain.WithEnv(envSlice))
	}

	createOpts = append(createOpts, s.containerUserOpts(vm.ContainerUser(), vm, rootPolicyDenied(pe, vm.AllowRoot, limits))...)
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

// maxManifestBytes caps manifest.json in an imported archive.
const maxManifestBytes = 4 << 20

// receiveArchiveEntries reads the archive's entries after the manifest: the
// image, imported as it is read, then the drives, each received as it is
// read. Nothing is held in memory whole. It returns the volumes it created,
// also on failure, so the caller can delete them.
// charge is called with each drive entry's size before it is received.
func (s *VMService) receiveArchiveEntries(ctx context.Context, tr *tar.Reader, zr io.Reader, manifest *ExportManifest, driveSizes map[string]uint64, charge func(name string, streamSize int64) error) ([]string, error) {
	want := make(map[string]bool, len(manifest.Drives))
	for _, d := range manifest.Drives {
		want[d.Name] = true
	}
	var created []string
	imageDone := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return created, fmt.Errorf("read tar: %w", err)
		}
		switch {
		case hdr.Name == "manifest.json":
			return created, fmt.Errorf("archive has a second manifest.json: %w", domain.ErrValidation)
		case hdr.Name == "image.tar":
			if imageDone {
				return created, fmt.Errorf("archive has a second image.tar: %w", domain.ErrValidation)
			}
			if _, err := s.runtime.ImportImage(ctx, tr); err != nil {
				return created, fmt.Errorf("import image: %w", err)
			}
			imageDone = true
		case strings.HasPrefix(hdr.Name, "drives/") && strings.HasSuffix(hdr.Name, ".btrfs"):
			name := strings.TrimSuffix(strings.TrimPrefix(hdr.Name, "drives/"), ".btrfs")
			if !want[name] {
				continue // not in the manifest: skipped, as before
			}
			if !imageDone {
				return created, fmt.Errorf("archive has drive %s before image.tar: %w", name, domain.ErrValidation)
			}
			delete(want, name)
			if err := charge(name, hdr.Size); err != nil {
				return created, fmt.Errorf("drive %s: %w", name, err)
			}
			if err := s.storage.ReceiveVolume(ctx, name, tr, driveSizes[name]); err != nil {
				return created, fmt.Errorf("receive drive %s: %w", name, err)
			}
			created = append(created, name)
			if err := s.storage.SetVolumeQuota(ctx, name, driveSizes[name]); err != nil {
				return created, fmt.Errorf("limit drive %s: %w", name, err)
			}
		}
	}
	if !imageDone {
		return created, fmt.Errorf("archive missing image.tar: %w", domain.ErrValidation)
	}
	for _, d := range manifest.Drives {
		if want[d.Name] {
			return created, fmt.Errorf("archive missing drive stream for %s: %w", d.Name, domain.ErrValidation)
		}
	}
	// Read the compressed stream to its end, which checks the last frame's
	// checksum, so a truncated or damaged archive is not taken as complete.
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return created, fmt.Errorf("read archive end: %w", err)
	}
	return created, nil
}

// ImportAndStartVM is ImportVM, followed with start by starting the VM. When
// the start fails, the imported VM and its drives are removed again before the
// error is returned: a migration's source restarts its own copy on an error,
// and the VM must not then exist on both nodes.
func (s *VMService) ImportAndStartVM(ctx context.Context, r io.Reader, strictDevices, start bool) (*ImportResult, error) {
	res, err := s.ImportVM(ctx, r, strictDevices)
	if err != nil {
		return res, err
	}
	if !start {
		s.emitImported(ctx, res)
		return res, nil
	}
	if err := s.StartVM(ctx, res.VM.ID); err != nil {
		if rmErr := s.removeImportedVM(ctx, res.VM.ID); rmErr != nil {
			return nil, fmt.Errorf("start imported VM: %w (removing it again failed: %v)", err, rmErr)
		}
		return nil, fmt.Errorf("start imported VM, removed it again: %w", err)
	}
	if vm, err := s.GetVM(ctx, res.VM.ID); err == nil {
		res.VM = vm
	}
	s.emitImported(ctx, res)
	return res, nil
}

// emitImported sends vm.moved for a VM a migration brought here (from this,
// the node that now runs it), or vm.created for any other import.
func (s *VMService) emitImported(ctx context.Context, res *ImportResult) {
	if res == nil || res.VM == nil {
		return
	}
	typ := domain.EventVMCreated
	if res.Moved {
		typ = domain.EventVMMoved
	}
	s.emitLifecycleEvent(ctx, typ, res.VM)
}

// removeImportedVM deletes a VM that ImportAndStartVM just imported, with its
// drives; that is part of the import, so it needs no other right.
func (s *VMService) removeImportedVM(ctx context.Context, id string) error {
	ctx = authorized(context.WithoutCancel(ctx))
	done := s.markStopping(id)
	defer done()
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	return s.deleteVMAndDrivesLocked(ctx, id)
}

// checkImportDevices authorizes and validates the manifest's devices. It returns
// the ones present on this host, with a warning for each missing one; a missing
// device is an error when strict.
func (s *VMService) checkImportDevices(pe domain.AppPolicy, p domain.Principal, owner string, tags []string, devices []ManifestDevice, strict bool, classes ...domain.DeviceClass) ([]domain.CreateDeviceParams, []string, error) {
	if len(devices) == 0 && len(classes) == 0 {
		return nil, nil, nil
	}
	if pe.Bound() {
		// An import defines the archive's devices on this host.
		if !isNodeAdmin(pe, p) {
			return nil, nil, fmt.Errorf("importing devices needs node:admin: %w", domain.ErrForbidden)
		}
	}

	all := make([]domain.CreateDeviceParams, 0, len(devices))
	for _, d := range devices {
		params, err := normalizeDevice(domain.CreateDeviceParams{
			Name: d.Name, HostPath: d.HostPath, ContainerPath: d.ContainerPath,
			Permissions: d.Permissions, GID: d.GID, Shared: d.Shared,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("device %q: %w", d.Name, err)
		}
		if err := checkDangerousDevice(params.HostPath, s.config.DangerousDeviceAllow); err != nil {
			return nil, nil, fmt.Errorf("device %q: %w", d.Name, err)
		}
		all = append(all, params)
	}

	if pe.Bound() {
		paths := make([]string, 0, len(all))
		for _, d := range all {
			paths = append(paths, d.HostPath)
		}
		hw := hardwareClassesOf(paths...)
		for _, c := range classes {
			if !domain.HasDeviceClass(hw, c) {
				hw = append(hw, c)
			}
		}
		if err := s.checkHardwarePolicy(domain.WithPrincipal(context.Background(), p), pe, hardwareCheck{
			owner: owner, persistent: domain.HasTag(tags, domain.TagDoNotReap), classes: hw,
		}); err != nil {
			return nil, nil, err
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

// importedOwner is the owner an imported VM gets. A cluster peer imports on a
// migration, and the VM keeps the owner it had on the source node; any other
// remote caller becomes the owner, and a local import has none, whatever the
// archive says.
func importedOwner(p domain.Principal, remote bool, manifestOwner string) string {
	if !remote {
		return ""
	}
	if p.IsClusterPeer() && manifestOwner != "" {
		return manifestOwner
	}
	return p.Subject
}

// importedDriveOwners returns the owner and tags each archive drive gets. A
// migration (from a cluster peer or the local host) keeps the drive's own
// owner, falling back to the VM's. A normal import gives every drive vmOwner.
// Drives keep their archived tags; archives from before drives had tags give
// them the VM's. Each drive is checked like a new one.
func (s *VMService) importedDriveOwners(ctx context.Context, p domain.Principal, remote bool, vmOwner string, manifest *ExportManifest) (map[string]string, map[string][]string, error) {
	owners := make(map[string]string, len(manifest.Drives))
	tags := make(map[string][]string, len(manifest.Drives))
	keep := !remote || p.IsClusterPeer()
	for _, d := range manifest.Drives {
		owner := vmOwner
		if keep && strings.TrimSpace(d.Owner) != "" {
			owner = strings.TrimSpace(d.Owner)
		}
		t := d.Tags
		if t == nil {
			t = manifest.VM.Tags
		}
		t, err := validateDriveTags(t)
		if err != nil {
			return nil, nil, fmt.Errorf("drive %s: %w", d.Name, err)
		}
		if err := s.authorizeNewDrive(ctx, owner, t); err != nil {
			return nil, nil, fmt.Errorf("drive %s: %w", d.Name, err)
		}
		owners[d.Name], tags[d.Name] = owner, t
	}
	return owners, tags, nil
}

// importedRunsAs is the runs_as an import keeps: only one that a migration sent,
// which comes from a cluster peer (or the local host).
func importedRunsAs(p domain.Principal, remote bool, runsAs string) string {
	if remote && !domain.RunsAsExempt(p) {
		return ""
	}
	return runsAs
}

// importedCreator is the creator of an imported VM: the one a migration sent,
// under the rule of importedRunsAs, and otherwise the caller, whose VM is new.
func importedCreator(ctx context.Context, p domain.Principal, remote bool, creator string) string {
	if remote && !domain.RunsAsExempt(p) {
		return creatorOf(ctx)
	}
	return creator
}
