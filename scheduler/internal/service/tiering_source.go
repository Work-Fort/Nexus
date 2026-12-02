package service

import (
	"context"
	"fmt"
	"path"
	"strings"

	"nexus/internal/domain"
)

// maxManifest is the largest manifest nexus writes (a variable so that a test can lower it).
var maxManifest = domain.TierMaxManifest

// tierMachine is what tiering needs of the machine: the model mover and small files.
type tierMachine interface {
	domain.ModelMover
	WriteFile(ctx context.Context, path string, data []byte) error
}

// tierSource is where a unit that is staged comes from. The only one now is cold storage on
// this machine (coldSide); a peer machine's cold or fast disk, read with a copy command, is
// another (README, "Tiering"). Whatever the source, the copy is checked afterwards against
// sums that do not come from the copy tool: the manifest's, or those made while the source was
// read, by Sums on the destination.
type tierSource interface {
	// Ready says whether the source can be read now; when it cannot, code and detail say why
	// (disk_unavailable for a volume that is not mounted).
	Ready(ctx context.Context) (code, detail string)
	// Units lists the units the source holds.
	Units(ctx context.Context) ([]domain.TierUnit, error)
	// Manifest returns the manifest of a model (nil when the source has none).
	Manifest(ctx context.Context, model string) (*domain.ModelManifest, error)
	// Fetch copies the files rels of unit to their temporary names under dstRoot, preparing the
	// directories nocow (relative to dstRoot) first; with hash it returns the sums made while
	// the source was read. progress, when set, is told the bytes copied so far. The source only
	// reads: every write is on this machine.
	Fetch(ctx context.Context, unit domain.TierUnit, rels []string, dstRoot string, nocow []string, hash bool, progress func(int64)) ([]domain.TierSum, error)
	// Name says what the source is, for a move's reason and a failure's detail.
	Name() string
}

// manifestStore reads and writes the manifests beside the models of a root: one small
// interface, so that the format and its place are in one spot.
type manifestStore interface {
	Read(ctx context.Context, model string) (*domain.ModelManifest, error)
	Write(ctx context.Context, m *domain.ModelManifest) error
}

// fileManifests keeps the manifests as files <root>/<model>.sha256.json.
type fileManifests struct {
	m    tierMachine
	root string
}

func (f fileManifests) path(model string) string {
	return path.Join(f.root, domain.ManifestName(model))
}

// Read returns the manifest of a model, nil when it has none; a file that cannot be read as a
// manifest is an error (it is never overwritten).
func (f fileManifests) Read(ctx context.Context, model string) (*domain.ModelManifest, error) {
	data, ok, err := f.m.ReadFile(ctx, f.path(model))
	if err != nil && strings.Contains(err.Error(), "over 16 MiB") {
		return nil, fmt.Errorf("%s: manifest over 16 MiB", domain.ManifestName(model))
	}
	if err != nil || !ok {
		return nil, err
	}
	m, err := domain.ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", domain.ManifestName(model), err)
	}
	return m, nil
}

// Write writes the manifest atomically.
func (f fileManifests) Write(ctx context.Context, m *domain.ModelManifest) error {
	data, err := m.Bytes()
	if err != nil {
		return err
	}
	if len(data) > maxManifest {
		return fmt.Errorf("%s: manifest over 16 MiB (%d bytes), so it cannot be kept", domain.ManifestName(m.Model), len(data))
	}
	return f.m.WriteLarge(ctx, f.path(m.Model), data)
}

// coldSide is cold storage on this machine: the source of a stage-in and the place a retire
// moves to. A volume that is not mounted is mounted by the configured command, once, when there
// is one.
type coldSide struct{ t *tierer }

func (c *coldSide) manifests() manifestStore {
	return fileManifests{m: c.t.mover, root: c.t.plan.Cold.Path}
}

// Ready checks that the cold volume is mounted. When it is not and disk.tiering.mount_command
// is set, the command is run once and the volume is looked at again. Nothing else is ever
// mounted.
func (c *coldSide) Ready(ctx context.Context) (code, detail string) {
	t := c.t
	v := t.plan.ColdVol
	_, code, detail = t.free(ctx, v)
	if code != domain.CodeDiskUnavailable {
		return code, detail
	}
	if len(t.plan.MountCommand) == 0 {
		return code, detail + "; cold storage is not mounted and no mount command is set, so nothing was moved"
	}
	t.log.Info("cold storage is not mounted: running the mount command", "volume", v.Name)
	if err := t.mover.Mount(ctx, t.plan.MountCommand); err != nil {
		t.log.Warn("the mount command failed", "volume", v.Name, "error", errText(err))
	}
	if _, code, detail = t.free(ctx, v); code == domain.CodeDiskUnavailable {
		return code, detail + "; the mount command was run once and cold storage is still not mounted, so nothing was moved"
	}
	return code, detail
}

func (c *coldSide) Units(ctx context.Context) ([]domain.TierUnit, error) {
	files, err := c.t.mover.Files(ctx, c.t.plan.Cold.Path)
	if err != nil {
		return nil, err
	}
	return domain.TierUnits(files), nil
}

func (c *coldSide) Manifest(ctx context.Context, model string) (*domain.ModelManifest, error) {
	return c.manifests().Read(ctx, model)
}

func (c *coldSide) Name() string { return "cold storage" }

func (c *coldSide) Fetch(ctx context.Context, u domain.TierUnit, rels []string, dstRoot string, nocow []string, hash bool, progress func(int64)) ([]domain.TierSum, error) {
	stop := c.t.watchCopy(ctx, c.t.tmpBytes(dstRoot, rels), u.Bytes, progress, nil, nil)
	defer stop()
	return c.t.mover.Copy(ctx, domain.CopyRequest{SrcRoot: c.t.plan.Cold.Path, DstRoot: dstRoot, Rels: rels, NoCow: nocow, Hash: hash})
}
