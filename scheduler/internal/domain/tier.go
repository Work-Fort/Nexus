package domain

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Tiering moves models between the fast models disk and cold storage by itself (see README,
// "Disk", "Tiering"). A unit is what moves: the entry at a fixed depth under a model root
// (by default the top-level entry, a file or a directory), or a file above that depth.

// Names of what a copy leaves behind while it runs; the recovery at start-up looks for them.
const (
	TierSuffixTmp = ".nexus-tmp"
	TierSuffixDel = ".nexus-del"
)

// Limits of the tiering settings.
const (
	// TierMaxManifest is the largest manifest that is read or written: 16 MiB.
	TierMaxManifest = 16 << 20
	// DefaultTierSettleMin is how many minutes a unit must be unchanged before it may be retired.
	DefaultTierSettleMin = 15
	// MaxTierSettleMin is the longest settle time that is accepted (a week).
	MaxTierSettleMin = 7 * 24 * 60
	// TierMountLimit is how long the mount command may run.
	TierMountLimit = 60 * time.Second
)

// Error codes of tiering.
const (
	// CodeModelMissing: a model the job needs is on neither disk; the job fails before its
	// server is touched.
	CodeModelMissing = "model_missing"
	// CodeTierFailed: a copy or its check failed while a model was staged.
	CodeTierFailed = "tier_failed"
)

// Directions of a move.
const (
	MoveRetire = "retire" // fast disk to cold storage
	MoveStage  = "stage"  // cold storage to fast disk
	MoveIntake = "intake" // a peer's fast disk to cold storage here (the peer's retire)
)

// MoveVerb says what a move did, in words: "retired to cold storage", "retired to store's cold
// storage", "staged on the fast disk", "taken into cold storage from laptop".
func MoveVerb(m ModelMove) string {
	switch {
	case m.Direction == MoveStage:
		return "staged on the fast disk"
	case m.Direction == MoveIntake:
		return "taken into cold storage from " + m.Peer
	case m.Peer != "":
		return "retired to " + m.Peer + "'s cold storage"
	}
	return "retired to cold storage"
}

// DiskTiering is config disk.tiering.
type DiskTiering struct {
	Enabled bool
	// FastRoot and ColdRoot are names of disk.model_roots; each names a volume.
	FastRoot, ColdRoot string
	// SettleMin is how many minutes a unit must have no file changed before it may be retired
	// (a download that still writes is never copied half done); 0 is DefaultTierSettleMin.
	SettleMin int
	// MountCommand, when set, is run once (no shell, no sudo, 60 seconds) when cold storage is
	// not mounted; the volume is then looked at again. Empty: nothing is ever mounted.
	MountCommand []string
	// Serve names the roots ("cold", "fast") that peers of peers.accept_workers_from may read
	// through this daemon (units, manifests, sums and holds, never a write). Empty: none.
	Serve []string
	// Sources are the peer machines a model may be staged from, tried in order after this
	// machine's cold storage.
	Sources []TierSourceCfg
	// ColdPeer, when its Peer is set, is cold storage on a peer instead of ColdRoot: a retire has
	// the peer take the unit (the peer copies it from this machine's fast root, which must be
	// served, and checks it), and it is the first source a unit is staged from. Its Root is cold.
	ColdPeer TierSourceCfg
	// AcceptInto are the peers whose retires this machine's cold root takes (README, "Cold storage
	// on a peer"). Empty: none.
	AcceptInto []TierIntakeCfg
	// Keep lists paths under the fast root (the baseline server's models, which the daemon cannot
	// know) that are never retired; each maps to its unit by the unit rule. An absolute path under
	// the fast root is the same as that path relative to it.
	Keep []string
	// StallMin is how many minutes a local copy or check of a unit may read nothing before it is
	// killed (0: the peers' default, 10). MinMiBs is the slowest a local copy or check may go on
	// average, in MiB/s: it sets the limit of one (the unit's bytes at that rate, at least
	// TierMinMoveLimit); 0 is DefaultTierMinMiBs.
	StallMin int
	MinMiBs  float64
}

// DefaultTierMinMiBs is the slowest a local copy or check may go on average by default.
const DefaultTierMinMiBs = 10

// TierMinMoveLimit is the shortest limit a local copy or check of a unit gets.
const TierMinMoveLimit = 30 * time.Minute

// Phases of a move that a job's staging shows (Staging.Step).
const (
	StepCopying   = "copying"
	StepVerifying = "verifying"
	StepPlacing   = "placing"
)

// TierSourceCfg is one entry of disk.tiering.sources: a peer's cold or fast root and the copy
// command that reads it. Copy is an argv with no shell; the words may hold {peer_host} (the
// peer's host on the data path), {src_root} (the root on the peer), {dst_root} (a staging
// directory on this machine), {files_from} (a file that lists the unit's files, one a line,
// relative to both roots) and {unit}.
type TierSourceCfg struct {
	Peer string
	Root string // "cold" or "fast"
	Host string // filled in from peers.list: the link, else the host of the url
	Copy []string
	// TimeoutMin is how long a copy of one unit may run (default 720); StallMin how long the
	// staging directory may stay the same size before the copy is killed (default 10).
	TimeoutMin, StallMin int
}

// TierIntakeCfg is one entry of disk.tiering.accept_into: a peer whose retires this machine's
// cold root takes. The copy reads the peer's fast root (Root is "fast"), so it is a source's
// settings; From lists the addresses the peer's calls come from (the entries of
// peers.accept_workers_from's syntax): the peer is known by them alone.
type TierIntakeCfg struct {
	TierSourceCfg
	From []string
}

// Timeout and Stall are the two limits with their defaults.
func (c TierSourceCfg) Timeout() time.Duration {
	if c.TimeoutMin <= 0 {
		return 12 * time.Hour
	}
	return time.Duration(c.TimeoutMin) * time.Minute
}
func (c TierSourceCfg) Stall() time.Duration {
	if c.StallMin <= 0 {
		return 10 * time.Minute
	}
	return time.Duration(c.StallMin) * time.Minute
}

// Name is how a move and a log line name the source.
func (c TierSourceCfg) Name() string { return "peer " + c.Peer + " " + c.Root }

// CopyVars are the variables a copy command may use.
var CopyVars = []string{"peer_host", "src_root", "dst_root", "files_from", "unit"}

var copyVarRe = regexp.MustCompile(`\{([a-z_]*)\}`)

// ExpandCopy fills the variables into the argv, word by word.
func (c TierSourceCfg) ExpandCopy(vars map[string]string) []string {
	out := make([]string, len(c.Copy))
	for i, w := range c.Copy {
		out[i] = copyVarRe.ReplaceAllStringFunc(w, func(m string) string { return vars[m[1:len(m)-1]] })
	}
	return out
}

func validTierSources(list []TierSourceCfg) error {
	for i, c := range list {
		if err := validTierSource(fmt.Sprintf("disk.tiering.sources[%d]", i), c); err != nil {
			return err
		}
	}
	return nil
}

// validTierSource checks one peer's copy settings; at is the key it is under.
func validTierSource(at string, c TierSourceCfg) error {
	if c.Peer == "" {
		return fmt.Errorf("%s.peer: name a peer of peers.list", at)
	}
	if c.Root != "cold" && c.Root != "fast" {
		return fmt.Errorf("%s.root: cold or fast, the root of the peer to read", at)
	}
	if c.TimeoutMin < 0 || c.StallMin < 0 {
		return fmt.Errorf("%s: timeout_min and stall_min are minutes, not negative", at)
	}
	if err := validTierMount(c.Copy); err != nil || len(c.Copy) == 0 {
		if err == nil {
			err = fmt.Errorf("disk.tiering.mount_command: a copy command is needed")
		}
		return fmt.Errorf("%s.copy: %s", at, strings.TrimPrefix(err.Error(), "disk.tiering.mount_command: "))
	}
	known := map[string]bool{}
	for _, v := range CopyVars {
		known[v] = true
	}
	for _, w := range c.Copy {
		for _, m := range copyVarRe.FindAllStringSubmatch(w, -1) {
			if !known[m[1]] {
				return fmt.Errorf("%s.copy: {%s} is not a variable (%s)", at, m[1], strings.Join(CopyVars, ", "))
			}
		}
	}
	return nil
}

// validAcceptInto checks disk.tiering.accept_into: each peer once, a copy command, and the
// addresses its calls come from, which no two entries share.
func validAcceptInto(list []TierIntakeCfg) error {
	peers, from := map[string]bool{}, map[string]string{}
	for i, c := range list {
		at := fmt.Sprintf("disk.tiering.accept_into[%d]", i)
		c.Root = "fast"
		if err := validTierSource(at, c.TierSourceCfg); err != nil {
			return err
		}
		if peers[c.Peer] {
			return fmt.Errorf("%s.peer: %q is listed twice", at, c.Peer)
		}
		peers[c.Peer] = true
		if len(c.From) == 0 {
			return fmt.Errorf("%s.from: the addresses the peer's calls come from (the connection's address, as peers.accept_workers_from lists them) are needed", at)
		}
		for _, e := range c.From {
			key, err := AllowKey(e)
			if err != nil {
				return fmt.Errorf("%s.from: %w", at, err)
			}
			if other, ok := from[key]; ok && other != c.Peer {
				return fmt.Errorf("%s.from: %s is also an address of %s: a call must name one peer", at, e, other)
			}
			from[key] = c.Peer
		}
	}
	return nil
}

// Settle is SettleMin with its default, as a duration.
func (t DiskTiering) Settle() time.Duration {
	if t.SettleMin <= 0 {
		return DefaultTierSettleMin * time.Minute
	}
	return time.Duration(t.SettleMin) * time.Minute
}

// TierPlan is the resolved roots and volumes of an enabled tiering.
type TierPlan struct {
	Fast, Cold       DiskRoot
	FastVol, ColdVol DiskVolume
	Settle           time.Duration
	MountCommand     []string
	Keep             []string
	Baseline         ModelsMount
	Serve            []string
	Sources          []TierSourceCfg
	// ColdPeer is set when cold storage is on a peer (Cold and ColdVol are then empty).
	ColdPeer   *TierSourceCfg
	AcceptInto []TierIntakeCfg
	// Stall is how long a local copy or check may read nothing; MinRate the slowest it may go,
	// in bytes a second (see DiskTiering).
	Stall   time.Duration
	MinRate int64
}

// MoveLimit is how long a local copy or check of n bytes may run: n at MinRate, at least
// TierMinMoveLimit.
func (p TierPlan) MoveLimit(n int64) time.Duration {
	rate := p.MinRate
	if rate <= 0 {
		rate = DefaultTierMinMiBs << 20
	}
	return max(TierMinMoveLimit, time.Duration(float64(n)/float64(rate)*float64(time.Second)))
}

// StallAfter is Stall with its default.
func (p TierPlan) StallAfter() time.Duration {
	if p.Stall <= 0 {
		return 10 * time.Minute
	}
	return p.Stall
}

// Tier returns the roots and volumes tiering works on; ok is false when it is off or the
// settings do not resolve (Validate refuses those).
func (d DiskSettings) Tier() (TierPlan, bool) {
	if !d.Tiering.Enabled {
		return TierPlan{}, false
	}
	return d.TierPlan()
}

// TierPlan resolves the roots whether or not tiering is enabled, so that what it would do can
// be previewed; ok is false when the two roots are not both configured with a volume.
func (d DiskSettings) TierPlan() (TierPlan, bool) {
	var p TierPlan
	remote := d.Tiering.ColdPeer.Peer != ""
	if d.Tiering.FastRoot == "" || (d.Tiering.ColdRoot == "") == !remote {
		return p, false
	}
	find := func(name string) (DiskRoot, DiskVolume, bool) {
		for _, r := range d.Roots {
			if r.Name == name {
				v, ok := d.Volume(r.Volume)
				return r, v, ok
			}
		}
		return DiskRoot{}, DiskVolume{}, false
	}
	var ok1, ok2 bool
	p.Fast, p.FastVol, ok1 = find(d.Tiering.FastRoot)
	if remote {
		c := d.Tiering.ColdPeer
		c.Root = "cold"
		p.ColdPeer, ok2 = &c, true
	} else {
		p.Cold, p.ColdVol, ok2 = find(d.Tiering.ColdRoot)
	}
	p.Settle = d.Tiering.Settle()
	p.MountCommand = d.Tiering.MountCommand
	p.Keep = NormalizeKeep(p.Fast.Path, d.Tiering.Keep)
	p.Baseline = d.BaselineModels
	p.Serve = d.Tiering.Serve
	p.Sources = d.Tiering.Sources
	p.AcceptInto = d.Tiering.AcceptInto
	p.Stall = time.Duration(d.Tiering.StallMin) * time.Minute
	p.MinRate = int64(d.Tiering.MinMiBs * (1 << 20))
	return p, ok1 && ok2
}

// NormalizeKeep makes the keep entries relative to the fast root: a path is cleaned, and an
// absolute one under fastPath loses that prefix. An entry that is not under the root, or that
// leaves it, is left out (validateKeep refuses those).
func NormalizeKeep(fastPath string, keep []string) []string {
	var out []string
	for _, k := range keep {
		if rel, ok := keepRel(fastPath, k); ok {
			out = append(out, rel)
		}
	}
	return out
}

func keepRel(fastPath, k string) (string, bool) {
	for _, part := range strings.Split(k, "/") {
		if part == ".." {
			return "", false
		}
	}
	c := path.Clean(k)
	if strings.HasPrefix(c, "/") {
		f := path.Clean(fastPath)
		if fastPath == "" || !strings.HasPrefix(c, f+"/") {
			return "", false
		}
		c = strings.TrimPrefix(c, f+"/")
	}
	if !ValidTierRel(c) {
		return "", false
	}
	return c, true
}

// validateKeep refuses a keep entry that is not a path under the fast root: one with "..", or an
// absolute one outside the fast root (fastPath is empty when the root is not known).
func validateKeep(fastPath string, keep []string) error {
	for _, k := range keep {
		if _, ok := keepRel(fastPath, k); !ok {
			return fmt.Errorf("disk.tiering.keep: %q must be a path under the fast root (relative to it, or absolute inside it), without ..", k)
		}
	}
	return nil
}

func (d DiskSettings) validateTiering() error {
	t := d.Tiering
	if !t.Enabled {
		fastPath := ""
		for _, r := range d.Roots {
			if r.Name == t.FastRoot {
				fastPath = r.Path
			}
		}
		return validateKeep(fastPath, t.Keep)
	}
	root := func(key, name string) (DiskRoot, error) {
		for _, r := range d.Roots {
			if r.Name == name {
				if r.Volume == "" {
					return r, fmt.Errorf("disk.tiering.%s: the root %q needs a volume (its free space is the floor)", key, name)
				}
				return r, nil
			}
		}
		return DiskRoot{}, fmt.Errorf("disk.tiering.%s: %q is not one of disk.model_roots", key, name)
	}
	f, err := root("fast_root", t.FastRoot)
	if err != nil {
		return err
	}
	if t.ColdPeer.Peer != "" {
		if err := validColdPeer(t); err != nil {
			return err
		}
	} else {
		c, err := root("cold_root", t.ColdRoot)
		if err != nil {
			return err
		}
		switch {
		case f.Name == c.Name:
			return fmt.Errorf("disk.tiering: fast_root and cold_root are the same root")
		case f.Volume == c.Volume:
			return fmt.Errorf("disk.tiering: the two roots are on the same volume %q, so moving a model frees nothing", f.Volume)
		}
	}
	if t.SettleMin < 0 || t.SettleMin > MaxTierSettleMin {
		return fmt.Errorf("disk.tiering.settle_min: a number of minutes from 1 to %d (default %d)", MaxTierSettleMin, DefaultTierSettleMin)
	}
	if t.StallMin < 0 || t.StallMin > 1440 {
		return fmt.Errorf("disk.tiering.stall_min: a number of minutes from 1 to 1440 (default 10)")
	}
	if t.MinMiBs < 0 || t.MinMiBs > 100000 {
		return fmt.Errorf("disk.tiering.min_mib_s: a rate in MiB/s from 0.1 to 100000 (default %d)", DefaultTierMinMiBs)
	}
	if err := validAcceptInto(t.AcceptInto); err != nil {
		return err
	}
	if err := validateKeep(f.Path, t.Keep); err != nil {
		return err
	}
	for _, r := range t.Serve {
		if r != "cold" && r != "fast" {
			return fmt.Errorf("disk.tiering.serve: %q is not cold or fast", r)
		}
	}
	if err := validTierSources(t.Sources); err != nil {
		return err
	}
	return validTierMount(t.MountCommand)
}

// validColdPeer checks cold storage on a peer: instead of cold_root, never mounted here, and the
// fast root served (the peer copies from it); this machine takes no peer's retires.
func validColdPeer(t DiskTiering) error {
	c := t.ColdPeer
	c.Root = "cold"
	served := map[string]bool{}
	for _, r := range t.Serve {
		served[r] = true
	}
	switch {
	case t.ColdRoot != "":
		return fmt.Errorf("disk.tiering: cold_root and cold are both set; cold storage is either a root here or a peer's")
	case len(t.MountCommand) > 0:
		return fmt.Errorf("disk.tiering.mount_command: cold storage is on a peer, so nothing is mounted here")
	case served["cold"]:
		return fmt.Errorf("disk.tiering.serve: cold storage is on a peer, so this machine has no cold root to serve")
	case !served["fast"]:
		return fmt.Errorf("disk.tiering.cold: the peer copies the units it takes from this machine's fast root, so disk.tiering.serve must include fast")
	case len(t.AcceptInto) > 0:
		return fmt.Errorf("disk.tiering.accept_into: cold storage is on a peer, so this machine takes no peer's retires")
	}
	if err := validTierSource("disk.tiering.cold", c); err != nil {
		return err
	}
	for i, s := range t.Sources {
		if s.Peer == c.Peer && s.Root == "cold" {
			return fmt.Errorf("disk.tiering.sources[%d]: %s's cold root is cold storage already (disk.tiering.cold), which is asked first", i, c.Peer)
		}
	}
	return nil
}

// validTierMount checks disk.tiering.mount_command: an argv with no empty word and no sudo.
func validTierMount(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	for _, w := range argv {
		if w == "" || strings.ContainsAny(w, "\x00\n") {
			return fmt.Errorf("disk.tiering.mount_command: every word must be non-empty text without a newline")
		}
	}
	switch path.Base(argv[0]) {
	case "sudo", "doas", "su", "pkexec":
		return fmt.Errorf("disk.tiering.mount_command: %s is never used; the command must work as the daemon's own user", path.Base(argv[0]))
	}
	return nil
}

// TierFile is one file (or symbolic link) under a model root, as the machine lists it; Rel is
// relative to the root.
type TierFile struct {
	Rel   string    `json:"rel"`
	Size  int64     `json:"size"`
	Mtime time.Time `json:"mtime"`
	Link  string    `json:"link,omitempty"` // the target of a symbolic link
}

// TierSum is the check of one file: its size and sha256, or the target of a symbolic link.
// Rel is as the caller named it.
type TierSum struct {
	Rel    string `json:"rel"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
}

// Same reports whether two checks of a file agree (the Rel is not compared).
func (a TierSum) Same(b TierSum) bool {
	return a.Size == b.Size && a.SHA256 == b.SHA256 && a.Link == b.Link
}

// TierUnit is what moves as one: its files, all under Rel when Dir is set, else the file or
// the shards of a split set (Rel is the first shard).
type TierUnit struct {
	Rel   string   `json:"rel"`
	Dir   bool     `json:"dir"`
	Files []string `json:"files"` // relative to the root, sorted
	// Sizes holds the size of each file (0 for a link), by its path in Files.
	Sizes  map[string]int64 `json:"sizes,omitempty"`
	Bytes  int64            `json:"bytes"`
	Newest time.Time        `json:"newest"` // the newest modification time of any file in it
}

func (u *TierUnit) sized(f TierFile) {
	if u.Sizes == nil {
		u.Sizes = map[string]int64{}
	}
	u.Sizes[f.Rel] = f.Size
}

// Model is the top-level name a unit belongs to: the folder (or file) its manifest is named after.
func (u TierUnit) Model() string {
	m, _, _ := strings.Cut(u.Rel, "/")
	return m
}

// TierHidden reports whether a path has a hidden part (a name that starts with a dot): such
// entries (.cache and the like) are never units and never moved.
func TierHidden(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

// shardRe names a shard of a split GGUF set: <name>-00001-of-00006.gguf.
var shardRe = regexp.MustCompile(`^(.+)-(\d{5})-of-(\d{5})\.gguf$`)

// shardKey is the set a file belongs to ("" when it is not a shard): directory, name and count.
func shardKey(rel string) string {
	m := shardRe.FindStringSubmatch(path.Base(rel))
	if m == nil {
		return ""
	}
	return path.Dir(rel) + "\x00" + m[1] + "\x00" + m[3]
}

// TierUnits applies the unit rule to the files of a root:
//
//   - a file directly under the root is a unit;
//   - inside a top-level directory each sub-directory is a unit (a variant) and each loose
//     file is a unit; a top-level directory that holds only files is one unit;
//   - the shards of a split GGUF set are one unit, wherever they sit;
//   - hidden entries, the leftovers of a copy (TierLeftover) and the manifests beside the models
//     (ManifestSuffix) are never part of a unit.
//
// The units are sorted by Rel.
func TierUnits(files []TierFile) []TierUnit { return TierUnitsWith(files, nil) }

// TierUnitsWith is TierUnits for files that may be only part of a model tree, such as a cold
// root that holds some units of a fast root: deep names the top-level directories known to have
// a sub-directory elsewhere, so that a loose file in one is a unit of its own even where none of
// its sub-directories is among files (seen alone, the directory would hold only files and be one
// unit).
func TierUnitsWith(files []TierFile, deep map[string]bool) []TierUnit {
	byRel := map[string]*TierUnit{}
	set := map[string]*TierUnit{} // split sets by key
	add := func(rel string, dir bool, f TierFile) {
		u := byRel[rel]
		if u == nil {
			u = &TierUnit{Rel: rel, Dir: dir}
			byRel[rel] = u
		}
		u.Files = append(u.Files, f.Rel)
		u.sized(f)
		u.Bytes += f.Size
		if f.Mtime.After(u.Newest) {
			u.Newest = f.Mtime
		}
	}
	addSet := func(f TierFile, k string) {
		u := set[k]
		if u == nil {
			u = &TierUnit{}
			set[k] = u
		}
		u.Files = append(u.Files, f.Rel)
		u.sized(f)
		u.Bytes += f.Size
		if f.Mtime.After(u.Newest) {
			u.Newest = f.Mtime
		}
	}
	// the top-level directories that have a sub-directory
	known := deep
	deep = map[string]bool{}
	for d, ok := range known {
		deep[d] = ok
	}
	visible := make([]TierFile, 0, len(files))
	for _, f := range files {
		if _, _, left := TierLeftover(f.Rel); left || TierHidden(f.Rel) || !ValidTierRel(f.Rel) ||
			(!strings.Contains(f.Rel, "/") && strings.Contains(f.Rel, ManifestSuffix)) {
			continue // a manifest beside a model is not a model
		}
		visible = append(visible, f)
		if segs := strings.Split(f.Rel, "/"); len(segs) > 2 {
			deep[segs[0]] = true
		}
	}
	for _, f := range visible {
		segs := strings.Split(f.Rel, "/")
		switch {
		case len(segs) == 1:
			if k := shardKey(f.Rel); k != "" {
				addSet(f, k)
			} else {
				add(f.Rel, false, f)
			}
		case !deep[segs[0]]:
			add(segs[0], true, f)
		case len(segs) == 2:
			if k := shardKey(f.Rel); k != "" {
				addSet(f, k)
			} else {
				add(f.Rel, false, f)
			}
		default:
			add(segs[0]+"/"+segs[1], true, f)
		}
	}
	out := make([]TierUnit, 0, len(byRel)+len(set))
	for _, u := range byRel {
		out = append(out, *u)
	}
	for _, u := range set {
		out = append(out, *u)
	}
	for i := range out {
		sort.Strings(out[i].Files)
		if out[i].Rel == "" {
			out[i].Rel = out[i].Files[0] // a split set is named by its first shard
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rel < out[j].Rel })
	return out
}

// TierDeep names the top-level directories that units show to have a sub-directory: those of a
// unit whose Rel has a "/" (only inside such a directory is a unit below the top level).
func TierDeep(units []TierUnit) map[string]bool {
	deep := map[string]bool{}
	for _, u := range units {
		if top, _, ok := strings.Cut(u.Rel, "/"); ok {
			deep[top] = true
		}
	}
	return deep
}

// TierRegroup applies the unit rule again to the files of units (TierUnitsWith), with the
// top-level directories in deep known to have a sub-directory: the units of a partial root (a
// cold root, a peer's listing) as the fast root would make them. A unit's Newest is kept as its
// files' time.
func TierRegroup(units []TierUnit, deep map[string]bool) []TierUnit {
	var files []TierFile
	for _, u := range units {
		for _, f := range u.Files {
			files = append(files, TierFile{Rel: f, Size: u.Sizes[f], Mtime: u.Newest})
		}
	}
	return TierUnitsWith(files, deep)
}

// TierUnitNamed finds the unit rel among files that may be only part of a model tree (a cold
// root, the files a peer sent): a rel with a "/" lies in a top-level directory that has a
// sub-directory, wherever that is, since no other unit is below the top level, so the rule is
// applied with that known. ok is false when no unit of files is rel.
func TierUnitNamed(files []TierFile, rel string) (TierUnit, bool) {
	var deep map[string]bool
	if top, _, nested := strings.Cut(rel, "/"); nested {
		deep = map[string]bool{top: true}
	}
	for _, u := range TierUnitsWith(files, deep) {
		if u.Rel == rel {
			return u, true
		}
	}
	return TierUnit{}, false
}

// TierLeftovers lists the files that an unfinished copy or removal left.
func TierLeftovers(files []TierFile) []TierFile {
	var out []TierFile
	for _, f := range files {
		if _, _, left := TierLeftover(f.Rel); left {
			out = append(out, f)
		}
	}
	return out
}

// TierNeeded returns the units that hold the paths a job needs. A need is a path relative to
// the root: a file (of a unit, a shard of a split set: the whole set), or a directory (every
// unit under it). The units that no file of matches are left out; missing lists those needs.
func TierNeeded(units []TierUnit, needs []string) (found []TierUnit, missing []string) {
	seen := map[string]bool{}
	for _, need := range needs {
		hit := false
		for _, u := range units {
			for _, f := range u.Files {
				if f == need || strings.HasPrefix(f, need+"/") {
					hit = true
					if !seen[u.Rel] {
						seen[u.Rel] = true
						found = append(found, u)
					}
					break
				}
			}
		}
		if !hit {
			missing = append(missing, need)
		}
	}
	return found, missing
}

// TierLeftover splits the name of an unfinished copy (kind TierSuffixTmp) or an unfinished
// removal (TierSuffixDel) into the unit it belongs to.
func TierLeftover(rel string) (unit, kind string, ok bool) {
	for _, k := range []string{TierSuffixTmp, TierSuffixDel} {
		if strings.HasSuffix(rel, k) && len(rel) > len(k) {
			return strings.TrimSuffix(rel, k), k, true
		}
	}
	return "", "", false
}

// ModelMover copies, checks and removes models on the machine, behind a vendor-neutral
// port. Paths are absolute and clean; rel is relative to its root and has no "..". Nothing
// here chooses what to move: TierUnits does, from Files.
type ModelMover interface {
	// Files lists the regular files and symbolic links under root, hidden entries left out
	// (leftovers of a copy included), unreadable ones too, sorted by path.
	Files(ctx context.Context, root string) ([]TierFile, error)
	// Copy copies each file srcRoot/rel to dstRoot/rel+TierSuffixTmp (a leftover of an earlier
	// try is replaced, the parent directories are made), keeping times and modes. It never
	// touches dstRoot/rel. The directories in req.NoCow are made first and given the
	// no-copy-on-write attribute where the file system has one (quietly nothing where it has
	// not). With req.Hash the sum of every file is returned, made from the one read of the source.
	Copy(ctx context.Context, req CopyRequest) ([]TierSum, error)
	// Sums reads root/rel for each rel and returns its size and sha256 (a link: its target).
	// A file that cannot be read is an error.
	Sums(ctx context.Context, root string, rels []string) ([]TierSum, error)
	// SumsWatched is Sums that keeps how far it has read in mark (a hidden file it removes when
	// it ends), for SumsRead: the check of a big copy reports progress and can be seen to stall.
	SumsWatched(ctx context.Context, root string, rels []string, mark string) ([]TierSum, error)
	// SumsRead is how many bytes the SumsWatched that keeps mark has read so far.
	SumsRead(ctx context.Context, mark string) (int64, error)
	// TmpBytes is the number of bytes of the temporary copies (rel+TierSuffixTmp) under root now.
	TmpBytes(ctx context.Context, root string, rels []string) (int64, error)
	// Rename renames a path; it fails when the target exists.
	Rename(ctx context.Context, from, to string) error
	// Remove deletes root/rel and then the parent directories that are left empty, below root.
	Remove(ctx context.Context, root, rel string) error
	// WriteLarge writes a file of up to TierMaxManifest bytes atomically (a temporary name, then a rename).
	WriteLarge(ctx context.Context, path string, data []byte) error
	// ReadFile reads a small file; ok is false when it is not there.
	ReadFile(ctx context.Context, path string) (data []byte, ok bool, err error)
	// NoCowDirs says which of the directories dirs (relative to root) have the
	// no-copy-on-write attribute; none where the file system does not know it.
	NoCowDirs(ctx context.Context, root string, dirs []string) ([]string, error)
	// Mount runs argv once, as it stands (no shell), for at most TierMountLimit.
	Mount(ctx context.Context, argv []string) error
	// RunCommand runs argv as it stands (no shell) for at most limit; when ctx ends or the limit
	// passes, the command's whole process group is killed. A copy command of a peer source.
	RunCommand(ctx context.Context, argv []string, limit time.Duration) error
	// DirBytes is the number of bytes of the files under a path (0 when it is not there).
	DirBytes(ctx context.Context, path string) (int64, error)
}

// CopyRequest is what ModelMover.Copy copies.
type CopyRequest struct {
	SrcRoot, DstRoot string
	Rels             []string
	NoCow            []string // directories relative to DstRoot
	Dirs             []string // directories relative to DstRoot that are only made
	Hash             bool
}

// ModelMove is one move, as a job records it.
type ModelMove struct {
	Unit      string    `json:"unit"`
	Direction string    `json:"direction"` // MoveRetire or MoveStage
	Bytes     int64     `json:"bytes"`
	Seconds   float64   `json:"seconds"`
	At        time.Time `json:"at"`
	Why       string    `json:"why,omitempty"`
	// Skipped says why a retire did not go through (the cold copy differs, the check failed);
	// the unit stayed where it was.
	Skipped string `json:"skipped,omitempty"`
	// Peer names the peer of a retire to its cold storage, or of an intake from it.
	Peer string `json:"peer,omitempty"`
	// CopiedBytes is how many bytes the move copied: 0 when cold storage held every file of the
	// unit already (only the sums were compared, so the time is that of reading them), less
	// than Bytes when it held some. Unset (null) for a move that did not go through, and for one
	// recorded before it was kept or whose cold peer does not say.
	CopiedBytes *int64 `json:"copied_bytes,omitempty"`
}

// Staging is what a job shows while its models are prepared: the job stays installing, with
// this as its phase. Done and Total are bytes of the copy under way.
type Staging struct {
	Phase string    `json:"phase"` // "preparing"
	Text  string    `json:"text"`  // "staging <unit> (stage)", "retiring <unit>"
	Unit  string    `json:"unit,omitempty"`
	// Step is the phase of the move under way: copying, verifying (the copy is read back for
	// its sums) or placing; Done and Total are of that phase.
	Step  string    `json:"step,omitempty"`
	Since time.Time `json:"since"`
	Done  int64     `json:"done_bytes,omitempty"`
	Total int64     `json:"total_bytes,omitempty"`
}

// EngineModelPaths lists the paths, relative to the models root, that a job's engine settings
// need: the values of the model flags, the path variables and the path keys of the config (the
// base merged with the job's), and the job's models directory. Sorted, without repeats. A path
// is a file, often one shard of a split set inside a variant directory; TierNeeded maps it to
// the unit that holds it.
func EngineModelPaths(e *EngineSettings, s ServerSpec) []string {
	if e == nil {
		return nil
	}
	set := map[string]bool{}
	add := func(rel string) {
		c := path.Clean(rel)
		if rel == "" || strings.HasPrefix(rel, "/") || c == "." || c == ".." || strings.HasPrefix(c, "../") {
			return
		}
		set[c] = true
	}
	under := func(rel string) string { // a value is relative to the job's models dir when that is mounted
		if e.JobDirMount() && s.ModelsDir != "" {
			return path.Join(s.ModelsDir, rel)
		}
		return rel
	}
	// value adds a path a job names: relative to the models mount, or absolute, as the engine's
	// container sees it (under ContainerModels) or as the host has it (under ModelsRootHost).
	value := func(v string) {
		switch {
		case !strings.HasPrefix(v, "/"):
			add(under(v))
		case e.ContainerModels != "" && strings.HasPrefix(v, strings.TrimSuffix(e.ContainerModels, "/")+"/"):
			add(under(strings.TrimPrefix(v, strings.TrimSuffix(e.ContainerModels, "/")+"/")))
		case e.ModelsRootHost != "" && strings.HasPrefix(v, strings.TrimSuffix(e.ModelsRootHost, "/")+"/"):
			add(strings.TrimPrefix(v, strings.TrimSuffix(e.ModelsRootHost, "/")+"/"))
		}
	}
	if e.JobDirMount() {
		for _, d := range EngineDirs(e, s) {
			add(d)
		}
	}
	for _, name := range e.ModelFlags {
		if f, ok := s.Flags[name]; ok && !f.Bare && !f.Remove {
			value(f.Value)
		}
	}
	for _, name := range e.EnvPathVars {
		if v, ok := s.Env[name]; ok {
			value(v)
		}
	}
	if len(e.ConfigPathKeys) > 0 {
		for _, leaf := range ConfigLeaves(MergeConfig(e.ConfigBase, s.Config)) {
			if v, ok := leaf.Value.(string); ok && e.IsConfigPathKey(leaf.Path) {
				value(v)
			}
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// TierCandidates lists the units that may be retired, least recently used first: not pinned
// and with no file changed within settle of now. recent counts the units kept for that. A unit
// no job has used has the newest change inside it as its last use, so a fresh download is not
// retired first; lastUse holds the stamps the daemon kept.
func TierCandidates(units []TierUnit, pinned map[string]bool, lastUse map[string]time.Time, now time.Time, settle time.Duration) (out []TierUnit, recent int) {
	for _, u := range units {
		switch {
		case pinned[u.Rel]:
		case now.Sub(u.Newest) < settle:
			recent++
		default:
			out = append(out, u)
		}
	}
	used := func(u TierUnit) time.Time {
		if t, ok := lastUse[u.Rel]; ok {
			return t
		}
		return u.Newest
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := used(out[i]), used(out[j])
		if !a.Equal(b) {
			return a.Before(b)
		}
		return out[i].Rel < out[j].Rel
	})
	return out, recent
}

// ValidTierRel reports whether rel can be moved: a clean relative path without control
// characters, at most 400 bytes.
func ValidTierRel(rel string) bool {
	if rel == "" || len(rel) > 400 || path.Clean(rel) != rel || strings.HasPrefix(rel, "/") || rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// TierPreviewUnit is one unit on the fast root as a preview shows it.
type TierPreviewUnit struct {
	Rel      string    `json:"rel"`
	Bytes    int64     `json:"bytes"`
	LastUse  time.Time `json:"last_use"`
	LastFrom string    `json:"last_use_from"` // "job" when a job used it, else "files" (its newest file)
	// Pin is why it is not retired ("needed by a job", "named in disk.tiering.keep", "held by a
	// peer", "changed in the last N minutes"), empty when it may be.
	Pin string `json:"pin"`
	// RetireOrder is 1 for the unit retired first, 0 when it is not a candidate.
	RetireOrder int `json:"retire_order"`
	// OnCold is true when cold storage already holds all of it, false when it does not, and nil
	// (null) when that is unknown: cold storage (here, or the cold peer) could not be read.
	OnCold *bool `json:"on_cold"`
}

// ModelsMount says where a server sees the models: the host directory mounted into its
// container, and the container path it is mounted at. The zero value says nothing is known.
type ModelsMount struct {
	Host, Container string
}

// Known reports whether both are set.
func (m ModelsMount) Known() bool { return m.Host != "" && m.Container != "" }

// MapModelPath maps a path a job names to a path relative to fastRoot: a container path under
// the mount's Container is taken to Host plus the rest, and a host path (so mapped, or as given)
// that is under fastRoot is made relative to it. Anything else, a relative path, one with "..",
// or one outside the fast root (a model on another disk), is not a unit's: ok is false.
func MapModelPath(fastRoot string, mounts []ModelsMount, v string) (rel string, ok bool) {
	if !strings.HasPrefix(v, "/") || strings.Contains(v, "/../") || strings.HasSuffix(v, "/..") {
		return "", false
	}
	c := path.Clean(v)
	host := c
	for _, m := range mounts {
		if !m.Known() {
			continue
		}
		cont := strings.TrimSuffix(m.Container, "/")
		if strings.HasPrefix(c, cont+"/") {
			host = path.Join(m.Host, strings.TrimPrefix(c, cont+"/"))
			break
		}
	}
	root := strings.TrimSuffix(fastRoot, "/")
	if root == "" || !strings.HasPrefix(host, root+"/") {
		return "", false
	}
	rel = strings.TrimPrefix(host, root+"/")
	return rel, ValidTierRel(rel)
}

// TierServerPaths lists the paths, relative to the fast root, that a job's inline server block
// (the baseline server, no engine) names: every flag and environment value that is an absolute
// path MapModelPath maps through the baseline's models mount to a place under the fast root.
// Sorted, without repeats. Values that are not such paths (numbers, names, models on other
// disks) are left out.
func TierServerPaths(p TierPlan, s ServerSpec) []string {
	set := map[string]bool{}
	add := func(v string) {
		if rel, ok := MapModelPath(p.Fast.Path, []ModelsMount{p.Baseline}, v); ok {
			set[rel] = true
		}
	}
	for _, f := range s.Flags {
		if !f.Bare && !f.Remove {
			add(f.Value)
		}
	}
	for _, f := range s.Environment {
		if !f.Bare && !f.Remove {
			add(f.Value)
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
