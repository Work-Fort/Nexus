package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Signed artifact links (POST /v1/delegated/jobs/{id}/artifact): a short-lived token a viewer
// downloads one artifact with, straight from the node that holds it
// (GET ArtifactLinkPathPrefix+token on that node's viewer-reachable origin). The token is the
// credential: it is never logged or stored, and it binds the origin, the job and its attempt,
// the artifact's name, digest and size, and the expiry. The origin re-checks all of them
// against the job and the file on disk before it serves anything, so a retry, a replaced or a
// removed artifact never makes an issued link serve something else.

// ArtifactLinkPathPrefix is the path of the signed download route; the token follows it.
const ArtifactLinkPathPrefix = "/v1/artifact-links/"

// MinArtifactLinkKeyBytes is the shortest signing key accepted.
const MinArtifactLinkKeyBytes = 32

// ErrArtifactLinkInvalid: the token is malformed, its signature is wrong, it was issued for
// another origin, or what it names is no longer that exact artifact.
var ErrArtifactLinkInvalid = errors.New("the artifact link is not valid")

// ErrArtifactLinkExpired: the token's expiry passed.
var ErrArtifactLinkExpired = errors.New("the artifact link has expired")

// ArtifactLinkClaims is what a token binds.
type ArtifactLinkClaims struct {
	Origin  string `json:"o"`
	JobID   string `json:"j"`
	Attempt int    `json:"a"`
	Name    string `json:"n"`
	SHA256  string `json:"d"`
	Bytes   int64  `json:"b"`
	Expires int64  `json:"e"` // Unix seconds
}

const artifactLinkVersion = "v1"

// SignArtifactLink returns the token for c, signed with key (HMAC-SHA-256).
func SignArtifactLink(key []byte, c ArtifactLinkClaims) (string, error) {
	if len(key) < MinArtifactLinkKeyBytes {
		return "", errors.New("artifact link key too short")
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	p := artifactLinkVersion + "." + base64.RawURLEncoding.EncodeToString(body)
	return p + "." + base64.RawURLEncoding.EncodeToString(artifactLinkMAC(key, p)), nil
}

// VerifyArtifactLink checks token's signature with key, that it was issued for origin and
// that it has not expired at now, and returns its claims.
func VerifyArtifactLink(key []byte, origin, token string, now time.Time) (ArtifactLinkClaims, error) {
	var c ArtifactLinkClaims
	if len(key) < MinArtifactLinkKeyBytes || len(token) > 4096 {
		return c, ErrArtifactLinkInvalid
	}
	i := strings.LastIndexByte(token, '.')
	if i < 0 || !strings.HasPrefix(token, artifactLinkVersion+".") {
		return c, ErrArtifactLinkInvalid
	}
	sig, err := base64.RawURLEncoding.DecodeString(token[i+1:])
	if err != nil || !hmac.Equal(sig, artifactLinkMAC(key, token[:i])) {
		return c, ErrArtifactLinkInvalid
	}
	body, err := base64.RawURLEncoding.DecodeString(token[len(artifactLinkVersion)+1 : i])
	if err != nil {
		return c, ErrArtifactLinkInvalid
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return ArtifactLinkClaims{}, ErrArtifactLinkInvalid
	}
	if c.Origin == "" || c.Origin != origin || c.JobID == "" || c.Attempt < 1 || c.Name == "" || len(c.SHA256) != 64 || c.Bytes < 0 {
		return ArtifactLinkClaims{}, ErrArtifactLinkInvalid
	}
	if !now.Before(time.Unix(c.Expires, 0)) {
		return ArtifactLinkClaims{}, ErrArtifactLinkExpired
	}
	return c, nil
}

func artifactLinkMAC(key []byte, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("nexus-artifact-link\x00"))
	m.Write([]byte(payload))
	return m.Sum(nil)
}
