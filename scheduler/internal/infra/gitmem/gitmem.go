// SPDX-License-Identifier: Apache-2.0

// Package gitmem reads one commit of a repository over the network and packs its files as an
// archive, all in memory: for a broker that may not write a checkout to its disk. gitfetch is
// the one that uses git itself. Git's own configuration (credential helpers, client
// certificates, insteadOf) does not apply here: https uses a user and password in the URL, ssh
// the agent of SSH_AUTH_SOCK and the user's known_hosts.
package gitmem

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// ErrTooLarge: the commit's files are more than may be held in memory.
var ErrTooLarge = errors.New("the repository's commit is larger than a stateless broker holds in memory")

// Git reads commits. MaxBytes bounds both what is received and what it unpacks to (default 256
// MiB); CABundle adds certificate authorities (PEM) to the system's.
type Git struct {
	MaxBytes int64
	CABundle []byte
}

var _ domain.SourceArchiver = Git{}

const fetched = plumbing.ReferenceName("refs/nexus/source")

// Archive implements domain.SourceArchiver. Symbolic links and submodules are left out, as
// they are from a checkout that is packed for a cloud task.
func (g Git) Archive(ctx context.Context, r domain.FetchRequest, w, log io.Writer) (string, error) {
	u, err := url.Parse(r.URL)
	if err == nil && (u.Scheme == "file" || (u.Scheme == "" && !domain.ValidJobRepoURL(r.URL))) {
		return "", fmt.Errorf("%w: a stateless broker reads no local repository", domain.ErrNoSource)
	}
	if !domain.ValidJobRepoURL(r.URL) {
		return "", fmt.Errorf("%w: the URL is not an https or ssh URL", domain.ErrNoSource)
	}
	if r.Ref == "" {
		return "", fmt.Errorf("%w: a ref is needed", domain.ErrNoSource)
	}
	limit := g.MaxBytes
	if limit <= 0 {
		limit = 256 << 20
	}
	st := &store{Storage: memory.NewStorage(), max: limit}
	remote := git.NewRemote(st, &config.RemoteConfig{Name: "origin", URLs: []string{r.URL}})
	src := r.Ref
	if !domain.ValidCommit(r.Ref) {
		refs, err := remote.ListContext(ctx, &git.ListOptions{CABundle: g.CABundle})
		if err != nil {
			return "", fmt.Errorf("list the refs: %w", err)
		}
		if src = resolve(refs, r.Ref); src == "" {
			return "", fmt.Errorf("%w: no ref %s in the repository", domain.ErrNoSource, r.Ref)
		}
	}
	_, _ = fmt.Fprintf(log, "fetching %s\n", src)
	if err := remote.FetchContext(ctx, &git.FetchOptions{Depth: 1, Tags: git.NoTags, Progress: log, CABundle: g.CABundle,
		RefSpecs: []config.RefSpec{config.RefSpec("+" + src + ":" + fetched.String())}}); err != nil {
		return "", fmt.Errorf("fetch: %w", err)
	}
	ref, err := st.Reference(fetched)
	if err != nil {
		return "", fmt.Errorf("fetch: %w", err)
	}
	commit, err := commitOf(st, ref.Hash())
	if err != nil {
		return "", err
	}
	if domain.ValidCommit(r.Ref) && commit.Hash.String() != r.Ref {
		return "", fmt.Errorf("%w: got %s, not the commit asked for", domain.ErrNoSource, commit.Hash)
	}
	if err := pack(ctx, commit, w); err != nil {
		return "", fmt.Errorf("pack the commit: %w", err)
	}
	_, _ = fmt.Fprintf(log, "packed commit %s\n", commit.Hash)
	return commit.Hash.String(), nil
}

// resolve finds the ref git would take for name.
func resolve(refs []*plumbing.Reference, name string) string {
	for _, format := range []string{"%s", "refs/%s", "refs/tags/%s", "refs/heads/%s"} {
		want := fmt.Sprintf(format, name)
		for _, ref := range refs {
			if ref.Name().String() == want {
				if ref.Type() == plumbing.SymbolicReference {
					return ref.Target().String()
				}
				return want
			}
		}
	}
	return ""
}

// commitOf follows annotated tags to their commit.
func commitOf(st *store, h plumbing.Hash) (*object.Commit, error) {
	for range 10 {
		if c, err := object.GetCommit(st, h); err == nil {
			return c, nil
		}
		tag, err := object.GetTag(st, h)
		if err != nil {
			return nil, fmt.Errorf("%w: the ref names no commit", domain.ErrNoSource)
		}
		h = tag.Target
	}
	return nil, fmt.Errorf("%w: too many nested tags", domain.ErrNoSource)
}

// pack writes the commit's regular files as a zstd tar.
func pack(ctx context.Context, c *object.Commit, w io.Writer) error {
	tree, err := c.Tree()
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return err
	}
	defer func() { _ = zw.Close() }()
	tw := tar.NewWriter(zw)
	when := c.Committer.When.UTC().Truncate(time.Second)
	err = tree.Files().ForEach(func(f *object.File) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		mode := int64(0o644)
		switch f.Mode {
		case filemode.Regular, filemode.Deprecated:
		case filemode.Executable:
			mode = 0o755
		default:
			return nil
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.Name, Mode: mode, Size: f.Size, ModTime: when}); err != nil {
			return err
		}
		r, err := f.Reader()
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		_, err = io.Copy(tw, r)
		return err
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// store keeps the objects in memory. It takes a pack as a whole and looks at the sizes in it
// before anything is unpacked, so that a small pack cannot grow past max.
type store struct {
	*memory.Storage
	max int64
}

// PackfileWriter implements storer.PackfileWriter.
func (s *store) PackfileWriter() (io.WriteCloser, error) { return &packBuffer{s: s}, nil }

// packBuffer holds a pack. Its buffer is not embedded: io.Copy would use its ReadFrom and pass
// the limit by.
type packBuffer struct {
	buf bytes.Buffer
	s   *store
}

func (p *packBuffer) Write(b []byte) (int, error) {
	if int64(p.buf.Len()+len(b)) > p.s.max {
		return 0, ErrTooLarge
	}
	return p.buf.Write(b)
}

// Close unpacks what was received.
func (p *packBuffer) Close() error {
	if p.buf.Len() == 0 {
		return nil
	}
	if err := checkSizes(p.buf.Bytes(), p.s.max); err != nil {
		return err
	}
	parser, err := packfile.NewParserWithStorage(packfile.NewScanner(bytes.NewReader(p.buf.Bytes())), p.s.Storage)
	if err != nil {
		return err
	}
	_, err = parser.Parse()
	return err
}

// checkSizes adds up what the objects of a pack unpack to.
func checkSizes(pack []byte, limit int64) error {
	sc := packfile.NewScanner(bytes.NewReader(pack))
	_, n, err := sc.Header()
	if err != nil {
		return err
	}
	var total int64
	for range n {
		h, err := sc.NextObjectHeader()
		if err != nil {
			return err
		}
		// the declared size bounds what is read here; a longer object is refused
		out := &sizeWriter{left: h.Length}
		if total += h.Length; h.Length < 0 || total > limit {
			return ErrTooLarge
		}
		if _, _, err := sc.NextObject(out); err != nil {
			return err
		}
		if h.Type == plumbing.OFSDeltaObject || h.Type == plumbing.REFDeltaObject {
			size := out.deltaTarget()
			if size > uint64(limit) {
				return ErrTooLarge
			}
			if total += int64(size); total > limit {
				return ErrTooLarge
			}
		}
	}
	return nil
}

// sizeWriter drops what is written, up to left bytes, and keeps the start.
type sizeWriter struct {
	left int64
	head []byte
}

func (w *sizeWriter) Write(b []byte) (int, error) {
	if w.left -= int64(len(b)); w.left < 0 {
		return 0, errors.New("an object of the pack is longer than it says")
	}
	if room := 2*binary.MaxVarintLen64 - len(w.head); room > 0 {
		w.head = append(w.head, b[:min(room, len(b))]...)
	}
	return len(b), nil
}

// deltaTarget is the size of the object a delta makes: the second of the two sizes it starts
// with.
func (w *sizeWriter) deltaTarget() uint64 {
	_, n := binary.Uvarint(w.head)
	if n <= 0 {
		return 1 << 62
	}
	size, n := binary.Uvarint(w.head[n:])
	if n <= 0 {
		return 1 << 62
	}
	return size
}
