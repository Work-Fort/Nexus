// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ExecTokenPrefix starts every exec token and is reserved for them.
const ExecTokenPrefix = "nxe_"

// AuthMethodExecToken is the AuthMethod of a request made with an exec token.
const AuthMethodExecToken = "exec_token"

// execTokenBytes is how many random bytes an exec token has.
const execTokenBytes = 32

// ErrExecTokenInvalid: the exec token is unknown, malformed, expired, revoked
// or its run is over. It is also why the context of a request made with the
// token ends as soon as the token does.
var ErrExecTokenInvalid = errors.New("the exec token is not valid or has ended")

// ExecToken is a short-lived credential for exec in one run of one VM. The
// token itself is never kept, only its hash.
type ExecToken struct {
	ID   string
	VMID string
	// Owner is the VM's owner at the mint; with another owner the token ended.
	Owner string
	// RunID is the run it is for (see VMRunInstanceID), empty for the next run
	// of a VM that isn't running.
	RunID     string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// ExecTokenGrant is a new exec token. Token is a SECRET: never log or store it.
type ExecTokenGrant struct {
	ID        string
	VMID      string
	Token     string
	ExpiresAt time.Time
}

// String leaves the token out, so that a grant can't be logged by accident.
func (g ExecTokenGrant) String() string { return "exec token " + g.ID + " of VM " + g.VMID }

// GoString is String, for %#v.
func (g ExecTokenGrant) GoString() string { return g.String() }

// ExecTokenStore keeps exec tokens by hash. A token that ended is removed, so
// nothing can bring it back.
type ExecTokenStore interface {
	// CreateExecToken stores t under hash and removes tokens that expired
	// before t was made.
	CreateExecToken(ctx context.Context, t *ExecToken, hash string) error
	// ExecTokenByHash returns ErrNotFound for a token that is not kept.
	ExecTokenByHash(ctx context.Context, hash string) (*ExecToken, error)
	// BindExecTokens gives the VM's tokens for the next run to runID and
	// removes those of every other run, in one transaction.
	BindExecTokens(ctx context.Context, vmID, runID string) error
	// DeleteExecToken removes one token of the VM, if it has it.
	DeleteExecToken(ctx context.Context, vmID, id string) error
	// DeleteExecTokens removes all tokens of the VM.
	DeleteExecTokens(ctx context.Context, vmID string) error
	// ExecTokenDefaultTTL is how long a token lasts when neither the request
	// nor the VM has a limit.
	ExecTokenDefaultTTL(ctx context.Context) (time.Duration, error)
}

// NewExecTokenSecret returns a new exec token and its hash.
func NewExecTokenSecret() (token, hash string, err error) {
	buf := make([]byte, execTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token = ExecTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return token, HashExecToken(token), nil
}

// HashExecToken returns the SHA-256 of a token, in hex.
func HashExecToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// WellFormedExecToken reports whether token looks like one Nexus minted.
func WellFormedExecToken(token string) bool {
	enc, ok := strings.CutPrefix(token, ExecTokenPrefix)
	return ok && len(enc) == base64.RawURLEncoding.EncodedLen(execTokenBytes)
}

type execGrantKey struct{}

// WithExecGrant marks ctx as a request made with an exec token of VM vmID: it
// may run commands in that VM and do nothing else.
func WithExecGrant(ctx context.Context, vmID string) context.Context {
	return context.WithValue(ctx, execGrantKey{}, vmID)
}

// ExecGrantFromContext returns the VM of the exec token a request was made with.
func ExecGrantFromContext(ctx context.Context) (vmID string, ok bool) {
	vmID, ok = ctx.Value(execGrantKey{}).(string)
	return vmID, ok
}

// ExecTokenCaller is who asks to mint or revoke exec tokens through another
// host. That host checked the caller's rights on a VM with this owner and
// these tags; the VM's own host checks the rest.
type ExecTokenCaller struct {
	Identity string   `json:"identity"`
	Owner    string   `json:"owner"`
	Tags     []string `json:"tags"`
}

type execTokenCallerKey struct{}

// WithExecTokenCaller attaches what a forwarding host reported about the
// caller. It only counts for a request of a cluster peer.
func WithExecTokenCaller(ctx context.Context, c ExecTokenCaller) context.Context {
	return context.WithValue(ctx, execTokenCallerKey{}, c)
}

// ExecTokenCallerFromContext returns what WithExecTokenCaller attached.
func ExecTokenCallerFromContext(ctx context.Context) (ExecTokenCaller, bool) {
	c, ok := ctx.Value(execTokenCallerKey{}).(ExecTokenCaller)
	return c, ok
}

// CreatorIdentity is the identity under which p is recorded as the creator of
// a VM, empty when p names nobody: without authentication, over loopback and
// for a cluster peer.
func CreatorIdentity(p Principal) string {
	if p.Subject == "" || p.AuthMethod == "loopback" || p.IsClusterPeer() {
		return ""
	}
	return p.Identity()
}

// ExecTokenError returns ErrExecTokenInvalid when the exec token that the
// request of ctx was made with has ended, which is then why it failed, and
// err otherwise.
func ExecTokenError(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), ErrExecTokenInvalid) {
		return ErrExecTokenInvalid
	}
	return err
}
