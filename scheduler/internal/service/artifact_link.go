package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"log/slog"
	"path"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Signed-link delivery of job artifacts (domain/artifact_link.go). The node that holds a job
// holds its artifact files, so it both signs the link (after the delegated viewer check) and
// is the origin the viewer downloads from. Bytes never pass through the head node, Flow or a
// Nexus API handler of another node.

// DefaultArtifactLinkTTL is how long a link works when the operator sets no TTL.
const DefaultArtifactLinkTTL = 5 * time.Minute

// MaxArtifactLinkTTL is the longest TTL accepted.
const MaxArtifactLinkTTL = time.Hour

// ArtifactLinkConfig is the signed-link backend: the operator-configured viewer-reachable
// origin of this node (scheme://host[:port], never taken from a request), the signing key and
// the links' lifetime.
type ArtifactLinkConfig struct {
	Origin string
	Key    []byte
	TTL    time.Duration
	// Now is the clock (nil: time.Now).
	Now func() time.Time
}

func (c *ArtifactLinkConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// SetArtifactLinks configures the signed-link backend (nil, an empty origin or a short key:
// none, and the delegated artifact route answers unavailable).
func (s *Service) SetArtifactLinks(c *ArtifactLinkConfig) {
	if c == nil || c.Origin == "" || len(c.Key) < domain.MinArtifactLinkKeyBytes {
		s.artifactLinks = nil
		return
	}
	cp := *c
	cp.Key = append([]byte(nil), c.Key...)
	if cp.TTL <= 0 {
		cp.TTL = DefaultArtifactLinkTTL
	}
	if cp.TTL > MaxArtifactLinkTTL {
		cp.TTL = MaxArtifactLinkTTL
	}
	s.artifactLinks = &cp
}

// ArtifactLink is a signed link to one artifact (workfort.nexus.v1.DelegatedJobArtifactLinkResponse).
// URL is a credential: never log it, never store it.
type ArtifactLink struct {
	Name      string
	SHA256    string
	Bytes     int64
	URL       string
	ExpiresAt time.Time
}

func (s *Service) artifactReader() (domain.ArtifactReader, bool) {
	r, ok := s.outputs.(domain.ArtifactReader)
	return r, ok
}

// recordedArtifact finds name among job's recorded artifacts (nil: none, or removed).
func recordedArtifact(job *domain.Job, name string) *domain.Artifact {
	if job == nil || !job.Spec.IsBuild() || job.Run.Build == nil || job.Run.Build.ArtifactsRemoved {
		return nil
	}
	for i := range job.Run.Build.Artifacts {
		if job.Run.Build.Artifacts[i].Name == name {
			return &job.Run.Build.Artifacts[i]
		}
	}
	return nil
}

// DelegatedArtifactLink issues the link for an authorized delegated viewer (ctx from
// AuthorizeDelegatedRead), for the attempt it was authorized with.
func (s *Service) DelegatedArtifactLink(ctx context.Context, name string) (*ArtifactLink, error) {
	pin, ok := delegatedPinOf(ctx)
	if !ok {
		return nil, errors.New("delegated artifact link without an authorized viewer")
	}
	cfg := s.artifactLinks
	if _, ok := s.artifactReader(); cfg == nil || !ok {
		return nil, domain.ErrArtifactLinkUnavailable
	}
	job, err := s.store.GetJob(ctx, pin.jobID)
	if err != nil {
		return nil, err
	}
	if job.Attempt != pin.attempt {
		return nil, &domain.DelegatedRefusal{Field: "attempt", Reason: "must be the job's current attempt"}
	}
	art := recordedArtifact(job, name)
	if art == nil {
		return nil, domain.ErrNotFound
	}
	exp := cfg.now().Add(cfg.TTL).Truncate(time.Second)
	tok, err := domain.SignArtifactLink(cfg.Key, domain.ArtifactLinkClaims{Origin: cfg.Origin, JobID: job.ID, Attempt: job.Attempt,
		Name: art.Name, SHA256: art.SHA256, Bytes: art.Bytes, Expires: exp.Unix()})
	if err != nil {
		return nil, err
	}
	s.audit(job.ID, "artifact_link", art.Name, 0)
	return &ArtifactLink{Name: art.Name, SHA256: art.SHA256, Bytes: art.Bytes, URL: cfg.Origin + domain.ArtifactLinkPathPrefix + tok, ExpiresAt: exp.UTC()}, nil
}

// OpenArtifactLink checks a signed token and opens exactly the artifact it names: the
// signature, the expiry and this node's origin; the job still at the token's attempt; the
// artifact still recorded with the token's digest and size; and the file on disk hashing to
// that digest. Anything else fails closed (domain.ErrArtifactLinkInvalid or
// ErrArtifactLinkExpired); the token is never logged.
func (s *Service) OpenArtifactLink(ctx context.Context, token string) (io.ReadCloser, domain.Artifact, error) {
	cfg := s.artifactLinks
	rd, ok := s.artifactReader()
	if cfg == nil || !ok {
		return nil, domain.Artifact{}, domain.ErrArtifactLinkUnavailable
	}
	c, err := domain.VerifyArtifactLink(cfg.Key, cfg.Origin, token, cfg.now())
	if err != nil {
		return nil, domain.Artifact{}, err
	}
	job, err := s.store.GetJob(ctx, c.JobID)
	if err != nil || job.Attempt != c.Attempt || s.HasIsolatedJob(ctx, c.JobID) {
		return nil, domain.Artifact{}, s.refuseLink(c, "job")
	}
	art := recordedArtifact(job, c.Name)
	if art == nil || art.SHA256 != c.SHA256 || art.Bytes != c.Bytes {
		return nil, domain.Artifact{}, s.refuseLink(c, "artifact")
	}
	rel := path.Join(domain.ArtifactsDir, art.Name)
	rc, size, err := rd.OpenFile(ctx, job.ID, rel)
	if err != nil {
		return nil, domain.Artifact{}, s.refuseLink(c, "file")
	}
	h := sha256.New()
	n, err := io.Copy(h, rc)
	_ = rc.Close()
	if err != nil || n != art.Bytes || size != art.Bytes || hex.EncodeToString(h.Sum(nil)) != art.SHA256 {
		return nil, domain.Artifact{}, s.refuseLink(c, "digest")
	}
	// Opened again to stream: what is served is counted and hashed once more by the caller's
	// verifyingReader, so a change between the check and the read cuts the download short.
	rc, size, err = rd.OpenFile(ctx, job.ID, rel)
	if err != nil || size != art.Bytes {
		if rc != nil {
			_ = rc.Close()
		}
		return nil, domain.Artifact{}, s.refuseLink(c, "file")
	}
	s.audit(job.ID, "artifact_link_download", art.Name, int(size))
	return &verifyingReader{rc: rc, h: sha256.New(), want: art.SHA256, left: art.Bytes}, *art, nil
}

func (s *Service) refuseLink(c domain.ArtifactLinkClaims, what string) error {
	slog.Warn("artifact link refused", "job", c.JobID, "attempt", c.Attempt, "artifact", c.Name, "mismatch", what)
	return domain.ErrArtifactLinkInvalid
}

// verifyingReader reads at most the recorded size and fails the final read if the bytes
// served don't hash to the recorded digest.
type verifyingReader struct {
	rc   io.ReadCloser
	h    hash.Hash
	want string
	left int64
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	if v.left <= 0 {
		if hex.EncodeToString(v.h.Sum(nil)) != v.want {
			return 0, domain.ErrArtifactLinkInvalid
		}
		return 0, io.EOF
	}
	if int64(len(p)) > v.left {
		p = p[:v.left]
	}
	n, err := v.rc.Read(p)
	v.left -= int64(n)
	_, _ = v.h.Write(p[:n])
	if err == io.EOF && v.left > 0 {
		return n, io.ErrUnexpectedEOF
	}
	if err == io.EOF {
		err = nil
	}
	return n, err
}

func (v *verifyingReader) Close() error { return v.rc.Close() }
