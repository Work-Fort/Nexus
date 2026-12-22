// SPDX-License-Identifier: Apache-2.0

// Package webbundle turns a directory of static web files (the output of any static
// web build) into the file index and launch metadata of a Combine web bundle
// (workfort.combine.v1.WebBundleFile / WebBundleLaunch / WebBundleManifest), checking
// Combine's path rules and size limits first. A rule that is broken is refused, never
// corrected. It knows nothing about the tool that produced the files.
package webbundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	"golang.org/x/text/unicode/norm"
	"google.golang.org/protobuf/encoding/protojson"
)

// Limits are Combine's per-bundle limits.
type Limits struct {
	MaxFiles     int
	MaxFileBytes int64
	MaxTotal     int64
}

// DefaultLimits: 256 files, 2 GiB per file, 2 GiB per bundle.
var DefaultLimits = Limits{MaxFiles: 256, MaxFileBytes: 2 << 30, MaxTotal: 2 << 30}

// LaunchFile is the name of the launch metadata file (ProtoJSON WebBundleLaunch) at the
// bundle root. The uploader reads it from there and does not upload it as a bundle
// file, so it is never part of the file index, and a build that already holds a file
// of that name is refused.
const LaunchFile = "workfort-bundle.json"

// MaxPathBytes is the longest path Combine accepts.
const MaxPathBytes = 1024

// ValidatePath reports whether p follows Combine's path rules.
func ValidatePath(p string) error {
	switch {
	case p == "":
		return errors.New("empty path")
	case len(p) > MaxPathBytes:
		return fmt.Errorf("path %q: longer than %d bytes", p, MaxPathBytes)
	case !utf8.ValidString(p):
		return fmt.Errorf("path %q: not valid UTF-8", p)
	case !norm.NFC.IsNormalString(p):
		return fmt.Errorf("path %q: not in Unicode NFC", p)
	case strings.ContainsRune(p, '\\'):
		return fmt.Errorf("path %q: contains a backslash", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path %q: contains a control character", p)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "":
			return fmt.Errorf("path %q: empty segment or leading/trailing slash", p)
		case ".", "..":
			return fmt.Errorf("path %q: contains a %q segment", p, seg)
		}
	}
	return nil
}

var mediaTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".htm":  "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".mjs":  "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".json": "application/json",
	".wasm": "application/wasm",
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".webp": "image/webp",
	".gif":  "image/gif",
	".svg":  "image/svg+xml",
	".ico":  "image/vnd.microsoft.icon",
	".txt":  "text/plain; charset=utf-8",
	".ogg":  "audio/ogg",
	".mp3":  "audio/mpeg",
	".wav":  "audio/wav",
	".webm": "video/webm",
	".mp4":  "video/mp4",
}

// MediaType is the media type a file is served with, by its extension.
func MediaType(p string) string {
	if t, ok := mediaTypes[strings.ToLower(path.Ext(p))]; ok {
		return t
	}
	return "application/octet-stream"
}

// Scan indexes every file under root. It refuses symlinks and anything that is not a
// regular file or directory, paths that break the rules, a LaunchFile at the root, an
// empty tree, and trees over the limits. Files come back sorted by path (unsigned bytes).
func Scan(root string, lim Limits) ([]*combinev1.WebBundleFile, error) {
	var files []*combinev1.WebBundleFile
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			if !d.IsDir() {
				return fmt.Errorf("%s: not a directory", root)
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if err := ValidatePath(rel); err != nil {
			return err
		}
		if rel == LaunchFile {
			return fmt.Errorf("%s: reserved for the launch metadata, which is written after indexing; remove it from the build", rel)
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s: symlinks are not allowed in a web bundle", rel)
		case d.IsDir():
			return nil
		case !d.Type().IsRegular():
			return fmt.Errorf("%s: not a regular file", rel)
		}
		if len(files) >= lim.MaxFiles {
			return fmt.Errorf("more than %d files in the bundle", lim.MaxFiles)
		}
		if info, err := d.Info(); err != nil {
			return err
		} else if info.Size() > lim.MaxFileBytes {
			return fmt.Errorf("%s: %d bytes, over the %d byte file limit", rel, info.Size(), lim.MaxFileBytes)
		}
		sum, size, err := hashFile(p)
		if err != nil {
			return err
		}
		if size > lim.MaxFileBytes {
			return fmt.Errorf("%s: %d bytes, over the %d byte file limit", rel, size, lim.MaxFileBytes)
		}
		total += size
		if total > lim.MaxTotal {
			return fmt.Errorf("bundle over the %d byte limit", lim.MaxTotal)
		}
		files = append(files, &combinev1.WebBundleFile{Path: rel, Sha256: sum, Size: size, MediaType: MediaType(rel)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no files (the export wrote nothing)", root)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// LaunchSource is the optional nexus-launch.json at the root of a project: generic
// launch metadata for the app. Every field is optional.
type LaunchSource struct {
	EntryPoint string `json:"entry_point"`
	Title      string `json:"title"`
	Cover      string `json:"cover"`
	Controls   []struct {
		Input  string `json:"input"`
		Action string `json:"action"`
	} `json:"controls"`
}

// LaunchOptions say where launch metadata comes from. Flags win over nexus-launch.json.
type LaunchOptions struct {
	ProjectDir string // reads nexus-launch.json from here, if present
	Title      string // overrides
	EntryPoint string // overrides; default index.html
	Cover      string // overrides
}

// readSource reads the optional nexus-launch.json of a project.
func readSource(projectDir string) (LaunchSource, error) {
	var src LaunchSource
	if projectDir == "" {
		return src, nil
	}
	b, err := os.ReadFile(filepath.Join(projectDir, "nexus-launch.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return src, nil
	case err != nil:
		return src, err
	}
	if !utf8.Valid(b) {
		return src, errors.New("nexus-launch.json: not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&src); err != nil {
		return src, fmt.Errorf("nexus-launch.json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return src, errors.New("nexus-launch.json: trailing data after the JSON object")
	}
	return src, nil
}

// CopyCover copies the cover image named by the options (flag, else nexus-launch.json)
// from the project into the bundle root at the same relative path, because a build tool
// need not write the project's images loose into its output. It does
// nothing when there is no cover or the bundle already has a file at that path, and
// refuses paths that break the rules, symlinks and anything not a regular file.
func CopyCover(o LaunchOptions, root string) error {
	src, err := readSource(o.ProjectDir)
	if err != nil {
		return err
	}
	cover := first(o.Cover, src.Cover)
	if cover == "" || o.ProjectDir == "" {
		return nil
	}
	if err := ValidatePath(cover); err != nil {
		return fmt.Errorf("launch: cover: %w", err)
	}
	// Writes go through an os.Root, so a symlink already in the bundle can't lead outside it.
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err := r.Lstat(filepath.FromSlash(cover)); err == nil {
		return nil
	}
	from := filepath.Join(o.ProjectDir, filepath.FromSlash(cover))
	// Every component must be a real directory or file: no symlink out of the project.
	cur := o.ProjectDir
	for _, seg := range strings.Split(cover, "/") {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("launch: cover %q: %w", cover, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("launch: cover %q: symlinks are not allowed", cover)
		}
	}
	fi, _ := os.Lstat(from)
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("launch: cover %q: not a regular file", cover)
	}
	if fi.Size() > DefaultLimits.MaxFileBytes {
		return fmt.Errorf("launch: cover %q: %d bytes, over the %d byte file limit", cover, fi.Size(), DefaultLimits.MaxFileBytes)
	}
	if err := checkCover(from); err != nil {
		return fmt.Errorf("launch: cover %q: %w", cover, err)
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	if dir := path.Dir(cover); dir != "." {
		if err := r.MkdirAll(filepath.FromSlash(dir), 0o755); err != nil {
			return fmt.Errorf("launch: cover %q: %w", cover, err)
		}
	}
	out, err := r.OpenFile(filepath.FromSlash(cover), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("launch: cover %q: %w", cover, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// BuildLaunch assembles and checks the launch metadata against the file index.
func BuildLaunch(o LaunchOptions, files []*combinev1.WebBundleFile, root string) (*combinev1.WebBundleLaunch, error) {
	src, err := readSource(o.ProjectDir)
	if err != nil {
		return nil, err
	}
	l := &combinev1.WebBundleLaunch{EntryPoint: first(o.EntryPoint, src.EntryPoint, "index.html"), Title: first(o.Title, src.Title), Cover: first(o.Cover, src.Cover)}
	for _, c := range src.Controls {
		l.Controls = append(l.Controls, &combinev1.WebBundleControl{Input: c.Input, Action: c.Action})
	}
	byPath := map[string]*combinev1.WebBundleFile{}
	for _, f := range files {
		byPath[f.Path] = f
	}
	if strings.ContainsFunc(l.Title, isControl) {
		return nil, errors.New("launch: title contains a control character")
	}
	if byPath[l.EntryPoint] == nil {
		return nil, fmt.Errorf("launch: entry point %q is not in the bundle", l.EntryPoint)
	}
	for i, c := range l.Controls {
		if strings.TrimSpace(c.Input) == "" || strings.TrimSpace(c.Action) == "" {
			return nil, fmt.Errorf("launch: control %d needs input and action", i+1)
		}
		if strings.ContainsFunc(c.Input, isControl) || strings.ContainsFunc(c.Action, isControl) {
			return nil, fmt.Errorf("launch: control %d contains a control character", i+1)
		}
	}
	if l.Cover != "" {
		if byPath[l.Cover] == nil {
			return nil, fmt.Errorf("launch: cover %q is not in the bundle", l.Cover)
		}
		if err := checkCover(filepath.Join(root, filepath.FromSlash(l.Cover))); err != nil {
			return nil, fmt.Errorf("launch: cover %q: %w", l.Cover, err)
		}
	}
	return l, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// checkCover sniffs PNG, JPEG or WebP magic bytes.
func checkCover(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	b := make([]byte, 12)
	n, _ := io.ReadFull(f, b)
	b = b[:n]
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")),
		bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}),
		len(b) == 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return nil
	}
	return errors.New("not a PNG, JPEG or WebP image")
}

// Digest is the bundle digest over the canonical form defined in web_bundle.proto.
func Digest(files []*combinev1.WebBundleFile, l *combinev1.WebBundleLaunch) string {
	var b bytes.Buffer
	field := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('\n')
	}
	field("workfort.combine.v1.web-bundle")
	field(l.GetEntryPoint())
	field(l.GetTitle())
	field(l.GetCover())
	field(strconv.Itoa(len(l.GetControls())))
	for _, c := range l.GetControls() {
		field(c.GetInput())
		field(c.GetAction())
	}
	sorted := append([]*combinev1.WebBundleFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	field(strconv.Itoa(len(sorted)))
	for _, f := range sorted {
		field(f.GetPath())
		field(f.GetSha256())
		field(strconv.FormatInt(f.GetSize(), 10))
		field(f.GetMediaType())
	}
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:])
}

var marshal = protojson.MarshalOptions{UseProtoNames: true, Multiline: true, Indent: "  "}

// MarshalIndex is the snake_case ProtoJSON of the file index ({"files": [...]}).
func MarshalIndex(files []*combinev1.WebBundleFile) ([]byte, error) {
	return marshal.Marshal(&combinev1.WebBundleManifest{Files: files})
}

// MarshalLaunch is the snake_case ProtoJSON of the launch metadata.
func MarshalLaunch(l *combinev1.WebBundleLaunch) ([]byte, error) { return marshal.Marshal(l) }

// WriteFileAtomic writes b to p through a temporary file in the same directory.
func WriteFileAtomic(p string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}
