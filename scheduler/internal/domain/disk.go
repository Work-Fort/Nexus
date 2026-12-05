package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// GiB and TiB in bytes.
const (
	GiB = int64(1) << 30
	TiB = int64(1) << 40
)

// Limits of the disk settings.
const (
	MinScanMinutes   = 1
	MaxScanMinutes   = 1440
	DefaultScanMin   = 15
	MinExpectGiB     = 0.1
	MaxExpectGiB     = 100000
	MaxPartialsShown = 10
	// DiskScanTimeout is how long one size scan may run on the machine before it is stopped.
	DiskScanTimeout = 10 * time.Minute
)

// The status of a watched volume.
const (
	VolumeOK      = "ok"
	VolumeLow     = "low"
	VolumeUnknown = "unknown"
	// VolumeNotMounted: the path is not a mount point (a removable disk that is not
	// plugged in). No free space is reported for it, and it raises no warning.
	VolumeNotMounted = "not_mounted"
)

// CodeDiskLow is the error code of a step refused because its volume would be left with
// less free space than its minimum.
const CodeDiskLow = "disk_low"

// CodeDiskUnavailable is the error code of a step refused because the volume it declares
// is not mounted.
const CodeDiskUnavailable = "disk_unavailable"

// ErrAlreadyScanning answers a rescan asked for while a scan runs.
var ErrAlreadyScanning = errors.New("already scanning")

// ErrDiskOff answers a disk request when the daemon watches no volume and no model root.
var ErrDiskOff = errors.New("not configured: set disk.volumes and disk.model_roots to watch disks")

// DiskVolume is a filesystem to watch (config disk.volumes).
type DiskVolume struct {
	Name       string  `json:"name"`
	Path       string  `json:"path"`
	MinFreeGiB float64 `json:"min_free_gib"`
}

// DiskRoot is a directory that holds models (config disk.model_roots): <root>/<model>/<variant>/...
type DiskRoot struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Volume, when set, names the volume the root lives on: while that volume is not
	// mounted the root is not scanned. Empty: the root is always scanned.
	Volume string `json:"volume,omitempty"`
}

// DiskSettings is what the daemon watches. The zero value watches nothing.
type DiskSettings struct {
	Volumes     []DiskVolume
	Roots       []DiskRoot
	ScanMinutes int
	// Tiering moves models between a fast root and a cold root by itself (see tier.go).
	Tiering DiskTiering
	// BaselineModels is where the baseline server (and the inline server blocks, which are variants
	// of it) sees its models: baseline.models_root_host and baseline.container_models.
	BaselineModels ModelsMount
}

// Enabled reports whether anything is watched.
func (d DiskSettings) Enabled() bool { return len(d.Volumes) > 0 || len(d.Roots) > 0 }

// Volume returns the volume of that name.
func (d DiskSettings) Volume(name string) (DiskVolume, bool) {
	for _, v := range d.Volumes {
		if v.Name == name {
			return v, true
		}
	}
	return DiskVolume{}, false
}

var diskNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// ValidDiskName reports whether s can name a volume or a model root.
func ValidDiskName(s string) bool { return diskNameRE.MatchString(s) }

// ValidDiskPath reports whether p is a clean absolute path without control characters.
// Spaces and other odd characters are allowed: every path is quoted where it is used.
func ValidDiskPath(p string) bool {
	if len(p) < 1 || len(p) > 400 || !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Validate checks the settings and names the first problem as "disk.<key>: ...".
func (d DiskSettings) Validate() error {
	names := map[string]bool{}
	for i, v := range d.Volumes {
		w := fmt.Sprintf("disk.volumes[%d]", i)
		switch {
		case !ValidDiskName(v.Name):
			return fmt.Errorf("%s.name: letters, digits, dot, underscore and dash, at most 32 characters", w)
		case names[v.Name]:
			return fmt.Errorf("%s.name: %q is used twice", w, v.Name)
		case !ValidDiskPath(v.Path):
			return fmt.Errorf("%s.path: a clean absolute path without control characters", w)
		case v.MinFreeGiB < 0 || v.MinFreeGiB > MaxExpectGiB || math.IsNaN(v.MinFreeGiB):
			return fmt.Errorf("%s.min_free_gib: a number of GiB from 0 to %d", w, MaxExpectGiB)
		}
		names[v.Name] = true
	}
	roots := map[string]bool{}
	for i, r := range d.Roots {
		w := fmt.Sprintf("disk.model_roots[%d]", i)
		switch {
		case !ValidDiskName(r.Name):
			return fmt.Errorf("%s.name: letters, digits, dot, underscore and dash, at most 32 characters", w)
		case roots[r.Name]:
			return fmt.Errorf("%s.name: %q is used twice", w, r.Name)
		case !ValidDiskPath(r.Path):
			return fmt.Errorf("%s.path: a clean absolute path without control characters", w)
		case r.Volume != "" && !names[r.Volume]:
			return fmt.Errorf("%s.volume: %q is not one of disk.volumes", w, r.Volume)
		}
		roots[r.Name] = true
	}
	if d.ScanMinutes < 0 || d.ScanMinutes > MaxScanMinutes {
		return fmt.Errorf("disk.scan_minutes: a number of minutes from %d to %d", MinScanMinutes, MaxScanMinutes)
	}
	return d.validateTiering()
}

// StepDisk is what a step declares it will write (the step field "disk").
type StepDisk struct {
	Volume    string  `json:"volume"`
	ExpectGiB float64 `json:"expect_gib"`
}

// parseStepDisk reads a step's disk field and checks it against the configured volumes.
func parseStepDisk(raw json.RawMessage, p *Policy, w string) (*StepDisk, []string) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, []string{w + " disk: an object {volume, expect_gib}"}
	}
	var errs []string
	for k := range doc {
		if k != "volume" && k != "expect_gib" {
			errs = append(errs, w+" disk: "+k+" is not a field; the fields are volume and expect_gib")
		}
	}
	d := &StepDisk{}
	if s, ok := doc["volume"].(string); ok {
		d.Volume = s
	}
	if n, ok := doc["expect_gib"].(float64); ok {
		d.ExpectGiB = n
	} else {
		errs = append(errs, w+fmt.Sprintf(" disk: expect_gib must be a number of GiB from %g to %d", MinExpectGiB, MaxExpectGiB))
	}
	if d.Volume == "" || !ValidDiskName(d.Volume) {
		errs = append(errs, w+" disk: volume must name a volume of the daemon's disk.volumes")
	} else if len(p.Disk.Volumes) == 0 {
		errs = append(errs, w+" disk: the feature is off on this daemon (disk.volumes is empty), so a step cannot declare what it writes")
	} else if _, ok := p.Disk.Volume(d.Volume); !ok {
		names := make([]string, 0, len(p.Disk.Volumes))
		for _, v := range p.Disk.Volumes {
			names = append(names, v.Name)
		}
		errs = append(errs, w+" disk: volume "+strconv.Quote(d.Volume)+" is not configured (the volumes are "+strings.Join(names, ", ")+")")
	}
	if _, ok := doc["expect_gib"].(float64); ok && (d.ExpectGiB < MinExpectGiB || d.ExpectGiB > MaxExpectGiB) {
		errs = append(errs, w+fmt.Sprintf(" disk: expect_gib must be a number of GiB from %g to %d", MinExpectGiB, MaxExpectGiB))
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return d, nil
}

// FmtGiB writes a number of GiB with at most one decimal and no trailing zero.
func FmtGiB(g float64) string {
	return strconv.FormatFloat(math.Round(g*10)/10, 'f', -1, 64)
}

// DiskUnavailableDetail is the detail of a step refused because its volume is not mounted.
func DiskUnavailableDetail(volume, path string) string {
	return volume + ": not mounted at " + path
}

// DiskGuard decides whether a step that will write expectGiB may start on a volume with
// freeBytes free and a minimum of minFreeGiB. When it may not, detail says why.
func DiskGuard(volume string, freeBytes int64, minFreeGiB, expectGiB float64) (ok bool, detail string) {
	free := float64(freeBytes) / float64(GiB)
	left := free - expectGiB
	if left >= minFreeGiB {
		return true, ""
	}
	return false, fmt.Sprintf("%s: %s GiB free, the step expects %s GiB, which would leave %s GiB, below the %s GiB minimum",
		volume, FmtGiB(free), FmtGiB(expectGiB), FmtGiB(left), FmtGiB(minFreeGiB))
}

// VolumeFree is what the machine says about one filesystem. Error is set when the path
// could not be read (the volume is then "unknown").
type VolumeFree struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	UsedBytes int64  `json:"used_bytes"`
	FreeBytes int64  `json:"free_bytes"`
	Error     string `json:"error,omitempty"`
	// NotMounted: the path is not a mount point, so there is no free space to report.
	NotMounted bool `json:"not_mounted,omitempty"`
}

// VariantScan is a directory at depth 2 of a model root.
type VariantScan struct {
	Name   string     `json:"name"`
	Bytes  int64      `json:"bytes"`
	Newest *time.Time `json:"newest,omitempty"`
}

// ModelScan is a directory at depth 1 of a model root, with its variants.
type ModelScan struct {
	Name     string        `json:"name"`
	Bytes    int64         `json:"bytes"`
	Newest   *time.Time    `json:"newest,omitempty"`
	Variants []VariantScan `json:"variants"`
}

// PartialFile is an unfinished download: a file named *.incomplete.
type PartialFile struct {
	Path  string    `json:"path"` // relative to the model root
	Bytes int64     `json:"bytes"`
	Mtime time.Time `json:"mtime"`
}

// Partials is the unfinished downloads under one model root.
type Partials struct {
	Count      int           `json:"count"`
	Bytes      int64         `json:"bytes"`
	CacheBytes int64         `json:"cache_bytes"` // the size of every directory named .cache
	Largest    []PartialFile `json:"largest"`     // at most MaxPartialsShown, largest first
}

// ModelRootScan is the result of scanning one model root. Error is set when the root
// could not be scanned (it is missing, say).
type ModelRootScan struct {
	Path       string      `json:"path"`
	TotalBytes int64       `json:"total_bytes"`
	Models     []ModelScan `json:"models"`
	Partials   Partials    `json:"partials"`
	Error      string      `json:"error,omitempty"`
}

// DiskReader reads the disks of the test machine. Both calls only read.
type DiskReader interface {
	// Free returns one entry per path, in order: size, used and free bytes of the
	// filesystem that holds it. A path that cannot be read has Error set.
	Free(ctx context.Context, paths []string) ([]VolumeFree, error)
	// Scan measures each model root: sizes by model and variant, and the partial
	// downloads. It runs at the lowest CPU and IO priority and may take minutes. One entry
	// per root, in order.
	Scan(ctx context.Context, roots []string) ([]ModelRootScan, error)
}

// VolumeStatus is a watched volume as shown.
type VolumeStatus struct {
	Name         string  `json:"name"`
	Path         string  `json:"path"`
	SizeBytes    int64   `json:"size_bytes"`
	UsedBytes    int64   `json:"used_bytes"`
	FreeBytes    int64   `json:"free_bytes"`
	MinFreeBytes int64   `json:"min_free_bytes"`
	MinFreeGiB   float64 `json:"min_free_gib"`
	Status       string  `json:"status"`
	Error        string  `json:"error,omitempty"`
}

// DiskRootStatus is a model root as shown: the name and path of the configuration with
// the latest scan.
type DiskRootStatus struct {
	Name string `json:"name"`
	// Volume is the volume the root lives on, when the configuration says so; NotMounted
	// is set while that volume is not mounted (the root is then not scanned and its old
	// numbers are not shown).
	Volume     string `json:"volume,omitempty"`
	NotMounted bool   `json:"not_mounted,omitempty"`
	ModelRootScan
}

// DiskScanInfo says when the last scan ran and how it went.
type DiskScanInfo struct {
	At       *time.Time `json:"at,omitempty"`
	Seconds  float64    `json:"seconds,omitempty"`
	Scanning bool       `json:"scanning"`
	Error    string     `json:"error,omitempty"`
}

// DiskStatus is the answer of GET /v1/disk.
type DiskStatus struct {
	Enabled bool             `json:"enabled"`
	Volumes []VolumeStatus   `json:"volumes"`
	Roots   []DiskRootStatus `json:"model_roots"`
	// ReadAt is when the free space was last read.
	ReadAt *time.Time   `json:"read_at,omitempty"`
	Scan   DiskScanInfo `json:"scan"`
	// ScanMinutes is the interval of the full scan.
	ScanMinutes int `json:"scan_minutes"`
	// Tiering is set when the daemon moves models between the fast and the cold root itself.
	Tiering *TierStatus `json:"tiering,omitempty"`
}

// TierStatus is the tiering part of the disk status.
type TierStatus struct {
	FastRoot string `json:"fast_root"`
	ColdRoot string `json:"cold_root"`
	// ColdPeer names the peer whose cold storage this machine's is (ColdRoot is then empty).
	ColdPeer string `json:"cold_peer,omitempty"`
	// Intakes are the units peers have asked this daemon to take into its cold root, while they
	// run and for a short time after.
	Intakes []TierIntake `json:"intakes,omitempty"`
	// SettleMin is how many minutes a unit must be unchanged before it is retired.
	SettleMin int `json:"settle_min"`
	// Mounts is set when a mount command is configured for cold storage.
	Mounts bool `json:"mount_command"`
	// Serves are the roots peers may read here; Sources the peers' roots a model may be staged from.
	Serves  []string `json:"serves"`
	Sources []string `json:"sources"`
	// Holds are the units a peer holds for staging, which are therefore not retired.
	Holds []TierHold `json:"holds"`
	// Warnings are things the operator should look at: a keep entry that matches no unit.
	Warnings []string `json:"warnings"`
	// Preview is set only when tiering is off: nothing is moved, and Units show what it would do.
	Preview bool `json:"preview"`
	// Units are the units on the fast root with their last use, pin and retire order, in both modes
	// (when tiering is on, retiring happens only when a step's disk check on the fast volume would fail).
	Units []TierPreviewUnit `json:"units,omitempty"`
	// PreviewError says why the unit list could not be made.
	PreviewError string `json:"preview_error,omitempty"`
	// Recent: the last moves, oldest first, at most 20.
	Recent []ModelMove `json:"recent_moves"`
}

// DiskLine is one volume's free space as the queue status carries it.
type DiskLine struct {
	Name         string `json:"name"`
	FreeBytes    int64  `json:"free_bytes"`
	MinFreeBytes int64  `json:"min_free_bytes"`
	Status       string `json:"status"`
}
