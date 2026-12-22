package service

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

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
	m        tierMachine
	root     string
	maxBytes int // 0 uses domain.TierMaxManifest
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
	capBytes := f.maxBytes
	if capBytes <= 0 {
		capBytes = domain.TierMaxManifest
	}
	if len(data) > capBytes {
		return fmt.Errorf("%s: manifest over 16 MiB (%d bytes), so it cannot be kept", domain.ManifestName(m.Model), len(data))
	}
	return f.m.WriteLarge(ctx, f.path(m.Model), data)
}

// coldStore is where a retire puts units, and the first source a unit is staged from. The one
// there is now is cold storage on this machine (coldSide).
type coldStore interface {
	tierSource
	// forRetire starts a retire (after Ready): it reads what the store holds once and returns
	// what puts the units of this retire.
	forRetire(ctx context.Context) (coldPut, error)
	// peek lists what the store holds without making it ready (recovery never mounts); ok is
	// false when it cannot be looked at now.
	peek(ctx context.Context) (files []domain.TierFile, ok bool)
	// dropLeftovers removes the unfinished copies among files (what peek listed).
	dropLeftovers(ctx context.Context, files []domain.TierFile)
}

// coldPut makes the cold store hold unit u of the fast root (fast: the fast root's files by
// path), checked; skipped says why it does not, and then nothing of the unit has changed on the
// fast root. What the store holds already is compared with the fast copy and never replaced.
// abort, when set, is the code that ends the whole retire (the store cannot be used at all).
// copied is the bytes copied when it holds the unit now (0: it held them all already), nil when
// that is not known.
type coldPut func(ctx context.Context, u domain.TierUnit, fast map[string]domain.TierFile, progress func(int64)) (copied *int64, skipped, abort string)

// coldSide is cold storage on this machine: the source of a stage-in and the place a retire
// moves to. A volume that is not mounted is mounted by the configured command, once, when there
// is one.
type coldSide struct{ t *tierer }

func (c *coldSide) manifests() manifestStore {
	return fileManifests{m: c.t.mover, root: c.t.plan.Cold.Path, maxBytes: c.t.maxManifest}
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

func (c *coldSide) forRetire(ctx context.Context) (coldPut, error) {
	files, err := c.t.mover.Files(ctx, c.t.plan.Cold.Path)
	if err != nil {
		return nil, err
	}
	cold := filesByRel(files)
	return func(ctx context.Context, u domain.TierUnit, fast map[string]domain.TierFile, progress func(int64)) (*int64, string, string) {
		copied, skipped := c.put(ctx, u, fast, cold, progress)
		return &copied, skipped, ""
	}, nil
}

func (c *coldSide) peek(ctx context.Context) ([]domain.TierFile, bool) {
	t := c.t
	if _, code, _ := t.free(ctx, t.plan.ColdVol); code != "" {
		return nil, false
	}
	files, err := t.mover.Files(ctx, t.plan.Cold.Path)
	if err != nil {
		return nil, false
	}
	return files, true
}

func (c *coldSide) dropLeftovers(ctx context.Context, files []domain.TierFile) {
	t, root := c.t, c.t.plan.Cold.Path
	// a peer's unit that this daemon was taking in when it stopped (an intake) left its staging
	if n, err := t.mover.DirBytes(ctx, path.Join(root, stageDir)); err == nil && n > 0 {
		t.log.Warn("tiering recovery: removing what an unfinished copy from a peer left", "entry", stageDir, "root", root, "bytes", n)
		if err := t.mover.Remove(ctx, root, stageDir); err != nil {
			t.log.Warn("tiering recovery: could not remove", "entry", stageDir, "error", errText(err))
		}
	}
	for _, f := range domain.TierLeftovers(files) {
		if _, kind, _ := domain.TierLeftover(f.Rel); kind != domain.TierSuffixTmp {
			continue
		}
		t.log.Warn("tiering recovery: removing an unfinished copy", "entry", f.Rel, "root", root)
		if err := t.mover.Remove(ctx, root, f.Rel); err != nil {
			t.log.Warn("tiering recovery: could not remove", "entry", f.Rel, "error", errText(err))
		}
	}
}

// put copies what cold storage lacks of the unit from the fast root (hashed while it is read,
// once), checks it against those sums, puts it in place and records it in the manifest. What
// cold storage has already is compared with the fast copy and never replaced. copied is the
// bytes copied.
func (c *coldSide) put(ctx context.Context, u domain.TierUnit, fast, cold map[string]domain.TierFile, progress func(int64)) (copied int64, skipped string) {
	t := c.t
	p := t.plan
	src := putSource{
		file: func(r string) domain.TierFile { return fast[r] },
		sums: func(ctx context.Context, rels []string) ([]domain.TierSum, string) {
			var bytes int64
			for _, r := range rels {
				bytes += fast[r].Size
			}
			fs, err := t.checkSums(ctx, p.Fast.Path, rels, bytes, progress)
			if err != nil {
				return nil, "the fast copy could not be read: " + errText(err)
			}
			return fs, ""
		},
		copy: func(ctx context.Context, rels []string, bytes int64, progress func(int64)) ([]domain.TierSum, error) {
			return t.localCopy(ctx, domain.CopyRequest{SrcRoot: p.Fast.Path, DstRoot: p.Cold.Path, Rels: rels, Hash: true}, bytes, progress)
		},
		nocow: func(ctx context.Context) []string {
			nocow, _ := t.mover.NoCowDirs(ctx, p.Fast.Path, unitDirs(u))
			return nocow
		},
	}
	_, why, copied := c.putWith(ctx, u, src, cold, progress)
	return copied, why
}

// putSource is where the files of a unit that cold storage takes come from: this machine's fast
// root, or a peer's (an intake). file gives a file's size and link; sums the sums of files that
// cold storage has already (why, when they cannot be had); copy copies files to their temporary
// names under the cold root and returns the sums to check them against (never the copy tool's
// word); nocow the directories that have the no-copy-on-write attribute at the source.
type putSource struct {
	file  func(rel string) domain.TierFile
	sums  func(ctx context.Context, rels []string) ([]domain.TierSum, string)
	copy  func(ctx context.Context, rels []string, bytes int64, progress func(int64)) ([]domain.TierSum, error)
	nocow func(ctx context.Context) []string
}

// Codes of a put that did not go through, for an intake's answer.
const (
	putFailed   = "failed"   // the copy or its check failed, or a file could not be read
	putManifest = "manifest" // the manifest cannot be read or written
)

// putWith makes cold storage hold the unit from src: what it has already is compared and never
// replaced, the rest is copied, checked, put in place and recorded in the manifest. code and why
// are "" when it holds the unit now; code is IntakeDiffers, disk_low, disk_unavailable,
// putManifest or putFailed otherwise. copied is the bytes copied (0 when it had every file).
func (c *coldSide) putWith(ctx context.Context, u domain.TierUnit, src putSource, cold map[string]domain.TierFile, progress func(int64)) (code, why string, copied int64) {
	t := c.t
	p := t.plan
	const differs = "cold storage has a different copy of it, which is never replaced"

	store := c.manifests()
	man, err := store.Read(ctx, u.Model())
	if err != nil {
		return putManifest, "its manifest in cold storage cannot be read, so it is left alone: " + errText(err), 0
	}
	if man == nil {
		man = domain.NewManifest(u.Model())
	}
	var present, absent []string
	var absentBytes int64
	for _, r := range u.Files {
		f := src.file(r)
		if cf, ok := cold[r]; ok {
			if cf.Size != f.Size || cf.Link != f.Link {
				return domain.IntakeDiffers, differs, 0
			}
			present = append(present, r)
		} else {
			absent = append(absent, r)
			absentBytes += f.Size
		}
	}
	var sums []domain.TierSum
	if len(present) > 0 {
		// the source's sums; cold storage's files are taken from the manifest when their sizes
		// match it, and read when they do not
		fs, why := src.sums(ctx, present)
		if why != "" {
			return putFailed, why, 0
		}
		want := map[string]domain.TierSum{}
		var unknown []string
		for _, r := range present {
			_, within := domain.ManifestPath(r)
			if ms, ok := man.Sum(within, r); ok && (ms.Link != "" || ms.Size == cold[r].Size) {
				want[r] = ms
			} else {
				unknown = append(unknown, r)
			}
		}
		if len(unknown) > 0 {
			cs, err := t.mover.Sums(ctx, p.Cold.Path, unknown)
			if err != nil {
				return putFailed, "cold storage's copy could not be read: " + errText(err), 0
			}
			for _, s := range cs {
				want[s.Rel] = s
			}
		}
		for _, f := range fs {
			if !f.Same(want[f.Rel]) {
				return domain.IntakeDiffers, differs, 0
			}
		}
		sums = append(sums, fs...)
	}
	if len(absent) > 0 {
		cf, code, detail := t.free(ctx, p.ColdVol)
		if code != "" {
			return code, detail, 0
		}
		if cf-absentBytes < floorBytes(p.ColdVol) {
			return domain.CodeDiskLow, fmt.Sprintf("cold storage would be left with %s GiB, below its %s GiB minimum", gib(cf-absentBytes), domain.FmtGiB(p.ColdVol.MinFreeGiB)), 0
		}
		// progress counts the files to copy only: the ones cold storage has were compared above
		hooksOf(ctx).setStep(domain.StepCopying, absentBytes)
		got, cerr := src.copy(ctx, absent, absentBytes, progress)
		if cerr != nil {
			if ctx.Err() != nil {
				return putFailed, "stopped", 0
			}
			t.dropTmp(ctx, p.Cold.Path, absent)
			if errors.Is(cerr, errSatisfied) {
				return putFailed, errSatisfied.Error() + ", so the copy was stopped", 0
			}
			return putFailed, "the copy failed: " + errText(cerr), 0
		}
		reason, err := t.place(ctx, p.Cold.Path, absent, sumsByRel(got), progress)
		if err != nil {
			return putFailed, "stopped", 0
		}
		if reason != "" {
			return putFailed, reason, 0
		}
		sums = append(sums, got...)
	}
	// which directories have the no-copy-on-write attribute is kept with the sums
	man.Apply(u, sums, src.nocow(ctx))
	if err := store.Write(ctx, man); err != nil {
		return putManifest, "it is in cold storage but its manifest could not be written: " + errText(err), 0
	}
	return "", "", absentBytes
}

func (c *coldSide) Fetch(ctx context.Context, u domain.TierUnit, rels []string, dstRoot string, nocow []string, hash bool, progress func(int64)) ([]domain.TierSum, error) {
	return c.t.localCopy(ctx, domain.CopyRequest{SrcRoot: c.t.plan.Cold.Path, DstRoot: dstRoot, Rels: rels, NoCow: nocow, Hash: hash}, u.Bytes, progress)
}
