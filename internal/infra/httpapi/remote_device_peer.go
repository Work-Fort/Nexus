// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// maxPeerRemoteDeviceBody bounds peer request and answer bodies.
const maxPeerRemoteDeviceBody = 4 << 20

// RemoteDevicePeers reaches the other nodes of the cluster for remote device
// discovery. Implementations call the peer-only routes over the cluster's
// authenticated peer transport.
type RemoteDevicePeers interface {
	// SelfID is this node's cluster ID.
	SelfID() string
	// Peers lists the other nodes' IDs.
	Peers() []string
	// CallPeer sends body (ProtoJSON) to peer's path with method and returns
	// the answer's body and status.
	CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error)
}

// RemoteDeviceVMOwners is optionally implemented by a RemoteDevicePeers that
// knows the cluster's replicated VM placement. ResolveVMOwner reports vmRef's
// canonical VM ID and owner node when a record exists.
type RemoteDeviceVMOwners interface {
	ResolveVMOwner(vmRef string) (canonicalID, ownerNodeID string, ok bool)
}

// otherPeers is peers.Peers() without empty IDs and this node, whatever the
// implementation returns.
func otherPeers(peers RemoteDevicePeers) []string {
	self := peers.SelfID()
	all := peers.Peers()
	out := make([]string, 0, len(all))
	for _, id := range all {
		if id == "" || id == self {
			continue
		}
		out = append(out, id)
	}
	return out
}

// RemoteDevicePeerStatus maps a peer error code to its HTTP status
// (#flow#4010 / #scope#3126).
func RemoteDevicePeerStatus(code nexusv1.RemoteDevicePeerErrorCode) int {
	switch code {
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION:
		return http.StatusBadRequest
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_INVALID_TOKEN:
		return http.StatusForbidden
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_NOT_FOUND,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_LEASE_NOT_FOUND:
		return http.StatusNotFound
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_AMBIGUOUS_DEVICE,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_LEASED,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_GENERATION,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_INSTANCE_MISMATCH,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_EXPIRED,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_REGISTRATION_EPOCH,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_OWNED,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_PROJECTION_REVISION,
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT:
		return http.StatusConflict
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAVAILABLE:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// writePeerError answers a typed RemoteDevicePeerError with its mapped status.
func writePeerError(w http.ResponseWriter, code nexusv1.RemoteDevicePeerErrorCode, msg string) {
	writeProto(w, RemoteDevicePeerStatus(code), &nexusv1.RemoteDevicePeerError{Code: code, Message: msg})
}

// peerTransport returns the authenticated transport peer of r and whether r may
// use the peer-only routes: only a node authenticated by its dedicated
// remote-device peer certificate (device_peer_mtls). Only with auth disabled
// (no principal at all) may any caller. The shared peer token, cluster:peers
// node certificates, loopback, OIDC users, agent certificates and API keys may
// not, also when remote_device_peers is disabled: disabling it disables
// cross-node remote devices rather than falling back to legacy peer auth.
func peerTransport(r *http.Request) (auth.Principal, bool) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		return auth.Principal{}, true
	}
	if p.IsDevicePeer() {
		return p, true
	}
	return p, false
}

// unauthenticatedAuthMethod marks a caller forwarded by a node running with
// authentication disabled. It is accepted only by a receiving node that also
// runs without authentication; it is never derived from an authenticated
// (loopback included) principal.
const unauthenticatedAuthMethod = "unauthenticated"

// forwardableAuthMethods are the user credential kinds a node may forward on
// behalf of a caller. Loopback, peer tokens and anything else are refused.
var forwardableAuthMethods = map[string]bool{"oidc": true, "mtls": true, "api_key": true, "apikey": true}

// callerIdentityKey carries the validated forwarded caller identity so a
// relay (C -> A -> B) keeps the original origin_node_id.
type callerIdentityKey struct{}

// withForwardedCaller stores the validated forwarded caller c in ctx.
func withForwardedCaller(ctx context.Context, c *nexusv1.PeerCallerIdentity) context.Context {
	return context.WithValue(ctx, callerIdentityKey{}, proto.Clone(c).(*nexusv1.PeerCallerIdentity))
}

// forwardedCaller is the validated forwarded caller stored in ctx, if any.
func forwardedCaller(ctx context.Context) (*nexusv1.PeerCallerIdentity, bool) {
	c, ok := ctx.Value(callerIdentityKey{}).(*nexusv1.PeerCallerIdentity)
	return c, ok && c != nil
}

// transportPeerID is the authenticated node ID of the transport peer: the
// device-peer certificate's mapped node, empty for anything else (auth
// disabled, or a principal the peer routes refuse).
func transportPeerID(p auth.Principal) string {
	if p.IsDevicePeer() {
		return p.DevicePeerID
	}
	return ""
}

// CallerIdentity is the sanitized forwarded identity of caller as seen by
// originNode. It never carries bearer tokens, API keys or peer tokens.
func CallerIdentity(caller auth.Principal, originNode string) *nexusv1.PeerCallerIdentity {
	return &nexusv1.PeerCallerIdentity{
		Subject:      caller.Subject,
		AuthMethod:   caller.AuthMethod,
		Email:        caller.Email,
		Groups:       slices.Clone(caller.Groups),
		OriginNodeId: originNode,
	}
}

// errForwardedCaller is a forwarded caller identity the receiving node refuses.
var errForwardedCaller = errors.New("forwarded caller refused")

// PrincipalFromCaller validates a forwarded caller and reconstructs its
// Principal for local policy evaluation. transport is the authenticated
// transport peer; when it names a node, caller.origin_node_id must match it.
// A loopback or empty identity is refused, and so is any credential scope
// restriction, which this node cannot enforce on a forwarded caller (deny
// closed).
func PrincipalFromCaller(c *nexusv1.PeerCallerIdentity, transport auth.Principal) (auth.Principal, nexusv1.RemoteDevicePeerErrorCode, error) {
	return principalFromCaller(c, transport, true)
}

// principalFromCaller is PrincipalFromCaller; pinOrigin requires
// origin_node_id to equal the transport peer (false on a relay hop, where the
// device node is pinned instead). The auth method must be a forwardable user
// credential; the unauthenticated marker is accepted only when this node runs
// without authentication (no transport principal).
func principalFromCaller(c *nexusv1.PeerCallerIdentity, transport auth.Principal, pinOrigin bool) (auth.Principal, nexusv1.RemoteDevicePeerErrorCode, error) {
	if c == nil || strings.TrimSpace(c.GetSubject()) == "" || strings.TrimSpace(c.GetAuthMethod()) == "" {
		return auth.Principal{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN, fmt.Errorf("%w: caller subject and auth_method are required", errForwardedCaller)
	}
	method := c.GetAuthMethod()
	authDisabled := transport.AuthMethod == ""
	if !forwardableAuthMethods[method] && (method != unauthenticatedAuthMethod || !authDisabled) {
		return auth.Principal{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN, fmt.Errorf("%w: auth method %q cannot be forwarded", errForwardedCaller, method)
	}
	if id := transportPeerID(transport); pinOrigin && id != "" && c.GetOriginNodeId() != id {
		return auth.Principal{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER, fmt.Errorf("%w: origin node %q is not the transport peer", errForwardedCaller, c.GetOriginNodeId())
	}
	if len(c.GetCredentialScopes()) > 0 {
		return auth.Principal{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN, fmt.Errorf("%w: credential scope restrictions cannot be enforced on a forwarded caller", errForwardedCaller)
	}
	return auth.Principal{
		Subject:    c.GetSubject(),
		AuthMethod: c.GetAuthMethod(),
		Email:      c.GetEmail(),
		Groups:     slices.Clone(c.GetGroups()),
	}, 0, nil
}

// localRemoteDeviceRecords are this node's devices, filtered to deviceID when
// set, as peer query records (lease fencing fields included).
func localRemoteDeviceRecords(mgr *remotedev.Manager, selfID, deviceID string) []*nexusv1.LocalRemoteDeviceRecord {
	list := RemoteDeviceListProto(mgr.List())
	out := make([]*nexusv1.LocalRemoteDeviceRecord, 0, len(list.Devices))
	for _, d := range list.Devices {
		if deviceID != "" && d.GetId() != deviceID {
			continue
		}
		rec := &nexusv1.LocalRemoteDeviceRecord{Device: d, OwnerNodeId: selfID}
		rec.ActiveLeaseId, rec.ActiveLeaseGeneration = mgr.ActiveLease(d.GetId())
		rec.RegistrationEpoch = mgr.RegistrationEpoch(d.GetId())
		if d.GetSessionOnly() {
			// Gone meanwhile: absent, which allows nobody.
			if dev, g, err := mgr.SessionGrants(d.GetId(), nil); err == nil {
				rec.SessionGrants = sessionGrantsProto(dev, g)
			}
		}
		out = append(out, rec)
	}
	return out
}

// handlePeerRemoteDeviceQuery serves POST /v1/peer/remote-devices/query: this
// node's own devices only (single hop, never recurses to other peers),
// filtered to what the forwarded caller may see. Lease fencing fields are
// filled only for leases the caller may extend or end.
func handlePeerRemoteDeviceQuery(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), selfID func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		transport, ok := peerTransport(r)
		if !ok {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER, "cluster peer authentication required")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxPeerRemoteDeviceBody))
		if err != nil {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION, "invalid body")
			return
		}
		var req nexusv1.QueryLocalRemoteDevicesRequest
		if err := wire.Unmarshal(body, &req); err != nil {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION, "invalid QueryLocalRemoteDevicesRequest")
			return
		}
		if isStandingGrant(req.GetCaller()) {
			answerStandingQuery(w, mgr, transport, selfID(), &req)
			return
		}
		caller, code, err := PrincipalFromCaller(req.GetCaller(), transport)
		if err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		ctx := auth.WithPrincipal(r.Context(), caller)
		writeProto(w, http.StatusOK, &nexusv1.QueryLocalRemoteDevicesResponse{
			NodeId:  selfID(),
			Devices: visibleRemoteDeviceRecords(ctx, policy, localRemoteDeviceRecords(mgr, selfID(), req.GetDeviceId())),
		})
	}
}

// visibleRemoteDeviceRecords filters recs to what ctx's caller may see. With
// nexus rules, device:use, device:attach and node:admin see every device and
// other callers only devices they own or lease. The active lease ID and
// generation stay set only where the caller may extend or end the lease.
func visibleRemoteDeviceRecords(ctx context.Context, policy func(context.Context) (domain.Principal, domain.AppPolicy), recs []*nexusv1.LocalRemoteDeviceRecord) []*nexusv1.LocalRemoteDeviceRecord {
	caller, hasCaller := auth.CallerFromContext(ctx)
	seeAll := !hasCaller || callerHas(ctx, policy, caller, "device:use", "device:attach", "node:admin")
	extend, end := mayExtendLease(ctx, policy), mayEndLease(ctx, policy)
	out := make([]*nexusv1.LocalRemoteDeviceRecord, 0, len(recs))
	for _, rec := range recs {
		d := rec.GetDevice()
		lessee := d.GetLease().GetLessee()
		if !seeAll && d.GetOwner() != caller.Subject && (lessee == "" || lessee != caller.Subject) {
			continue
		}
		mayFence := (extend == nil || extend(d.GetOwner())) || (end == nil || end(d.GetOwner(), lessee))
		if !mayFence {
			rec.ActiveLeaseId, rec.ActiveLeaseGeneration = "", 0
		}
		out = append(out, rec)
	}
	return out
}

// peerQueryResult is one peer's answer to a device query.
type peerQueryResult struct {
	peer    string
	devices []*nexusv1.LocalRemoteDeviceRecord
	err     error
}

// queryPeerRemoteDevices asks every peer for its local devices (deviceID
// filters when set). Each result carries its own error.
func queryPeerRemoteDevices(ctx context.Context, peers RemoteDevicePeers, caller *nexusv1.PeerCallerIdentity, deviceID string) []peerQueryResult {
	ids, err := remoteDeviceQueryTargets(ctx, peers, deviceID)
	if err != nil {
		return []peerQueryResult{{peer: "cluster", err: err}}
	}
	out := make([]peerQueryResult, len(ids))
	body, err := wire.Marshal(&nexusv1.QueryLocalRemoteDevicesRequest{Caller: caller, DeviceId: deviceID})
	var wg sync.WaitGroup
	for i, id := range ids {
		out[i].peer = id
		if err != nil {
			out[i].err = err
			continue
		}
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			resp, status, err := peers.CallPeer(ctx, id, http.MethodPost, "/v1/peer/remote-devices/query", body)
			if err != nil {
				out[i].err = err
				return
			}
			if status != http.StatusOK {
				out[i].err = fmt.Errorf("peer %s answered %d", id, status)
				return
			}
			var m nexusv1.QueryLocalRemoteDevicesResponse
			if err := wire.Unmarshal(resp, &m); err != nil {
				out[i].err = fmt.Errorf("peer %s: invalid answer: %w", id, err)
				return
			}
			for _, d := range m.GetDevices() {
				if d.GetOwnerNodeId() == "" {
					d.OwnerNodeId = id
				}
			}
			out[i].devices = m.GetDevices()
		}(i, id)
	}
	wg.Wait()
	return out
}

// RemoteDeviceOwner is the resolved owner of a device: this node (Local) or
// the peer NodeID, with the record it answered.
type RemoteDeviceOwner struct {
	Local  bool
	NodeID string
	Record *nexusv1.LocalRemoteDeviceRecord
}

// ownership resolution failures.
var (
	errAmbiguousDevice  = errors.New("remote device is claimed by more than one node")
	errOwnerUnavailable = errors.New("remote device ownership cannot be resolved: a peer is unavailable")
	errDeviceNotFound   = errors.New("remote device not found")
)

// ResolveRemoteDeviceOwner checks local ownership and every peer. More than
// one confirmed claimant is ambiguous (never pick the first), even when a peer
// could not be asked; otherwise any failed peer query fails closed (never a
// guessed owner or a false not found).
func ResolveRemoteDeviceOwner(ctx context.Context, mgr *remotedev.Manager, peers RemoteDevicePeers, caller *nexusv1.PeerCallerIdentity, deviceID string) (RemoteDeviceOwner, nexusv1.RemoteDevicePeerErrorCode, error) {
	var owners []RemoteDeviceOwner
	selfID := ""
	if peers != nil {
		selfID = peers.SelfID()
	}
	for _, rec := range localRemoteDeviceRecords(mgr, selfID, deviceID) {
		owners = append(owners, RemoteDeviceOwner{Local: true, NodeID: selfID, Record: rec})
	}
	var unreachable error
	if peers != nil {
		for _, res := range queryPeerRemoteDevices(ctx, peers, caller, deviceID) {
			if res.err != nil {
				if unreachable == nil {
					unreachable = fmt.Errorf("%w (%s)", errOwnerUnavailable, res.peer)
				}
				continue
			}
			for _, rec := range res.devices {
				if rec.GetDevice().GetId() == deviceID {
					owners = append(owners, RemoteDeviceOwner{NodeID: rec.GetOwnerNodeId(), Record: rec})
				}
			}
		}
	}
	// Two confirmed claimants are ambiguous whatever the unreachable peers
	// hold; otherwise an unreachable peer fails closed even beside one match.
	switch {
	case len(owners) > 1:
		return RemoteDeviceOwner{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_AMBIGUOUS_DEVICE, fmt.Errorf("%w: %s", errAmbiguousDevice, deviceID)
	case unreachable != nil:
		return RemoteDeviceOwner{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAVAILABLE, unreachable
	case len(owners) == 0:
		return RemoteDeviceOwner{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND, fmt.Errorf("remote device %s not found", deviceID)
	}
	return owners[0], 0, nil
}

// listClusterRemoteDevices merges local devices with every reachable peer's
// devices for the public GET /v1/remote-devices. Lease fencing fields are
// never exposed; unreachable peers are skipped for listing.
func listClusterRemoteDevices(ctx context.Context, mgr *remotedev.Manager, peers RemoteDevicePeers, caller *nexusv1.PeerCallerIdentity) *nexusv1.RemoteDeviceList {
	out := RemoteDeviceListProto(mgr.List())
	if peers == nil {
		return out
	}
	for _, res := range queryPeerRemoteDevices(ctx, peers, caller, "") {
		if res.err != nil {
			continue
		}
		for _, rec := range res.devices {
			if d := rec.GetDevice(); d != nil {
				out.Devices = append(out.Devices, proto.Clone(d).(*nexusv1.RemoteDevice))
			}
		}
	}
	return out
}

// replicatedRemoteDeviceList answers the public listing from the replicated ownership once the
// cutover is active (active == true), after a linearizable read, with zero peer RPCs: rows whose
// advisory liveness passed are hidden, and the caller sees only what visibleRemoteDeviceRecords
// allows. Before the cutover, or when peers cannot read the ownership, active is false and the
// caller keeps the legacy fan-out. A failed read (quorum loss) is an error: fail closed.
func replicatedRemoteDeviceList(ctx context.Context, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers) (*nexusv1.RemoteDeviceList, bool, error) {
	dir, ok := peers.(RemoteDeviceOwnerDirectory)
	if !ok {
		return nil, false, nil
	}
	rows, active, err := dir.ActiveRemoteDeviceRows(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", errOwnerUnavailable, err)
	}
	if !active {
		return nil, false, nil
	}
	now := time.Now().UnixMilli()
	recs := make([]*nexusv1.LocalRemoteDeviceRecord, 0, len(rows))
	for _, r := range rows {
		if !r.LiveAt(now) {
			continue
		}
		recs = append(recs, &nexusv1.LocalRemoteDeviceRecord{Device: replicatedRemoteDeviceProto(r), OwnerNodeId: r.OwnerNodeID})
	}
	out := &nexusv1.RemoteDeviceList{Devices: []*nexusv1.RemoteDevice{}}
	for _, rec := range visibleRemoteDeviceRecords(ctx, policy, recs) {
		out.Devices = append(out.Devices, rec.GetDevice())
	}
	slices.SortFunc(out.Devices, func(a, b *nexusv1.RemoteDevice) int { return strings.Compare(a.GetId(), b.GetId()) })
	return out, true, nil
}

// replicatedRemoteDeviceProto is the caller-safe public view of one replicated ownership row.
// The replicated lease projection never carries the bridge endpoint; an undecodable projection
// is omitted rather than guessed.
func replicatedRemoteDeviceProto(r consensus.ClusterRemoteDevice) *nexusv1.RemoteDevice {
	d := &nexusv1.RemoteDevice{Id: r.DeviceID, Kind: r.Kind, Serial: r.Serial, Label: r.Label,
		Owner: r.DeviceOwner, ConnectedAt: rfc3339ms(r.ConnectedAt), Busy: r.Busy, SessionOnly: r.SessionOnly}
	if len(r.Lease) > 0 && string(r.Lease) != "null" {
		var l nexusv1.RemoteDeviceLease
		if err := protojson.Unmarshal(r.Lease, &l); err == nil {
			l.Endpoint = ""
			d.Lease = &l
		}
	}
	return d
}

// publicCallerIdentity is the forwarded identity of the public route's caller.
// Client-supplied forwarding headers are never consulted.
func publicCallerIdentity(ctx context.Context, peers RemoteDevicePeers) *nexusv1.PeerCallerIdentity {
	self := ""
	if peers != nil {
		self = peers.SelfID()
	}
	if c, ok := forwardedCaller(ctx); ok {
		// Relaying a caller another node forwarded: keep its origin.
		return proto.Clone(c).(*nexusv1.PeerCallerIdentity)
	}
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		// Auth disabled: forward an explicit unauthenticated identity, which
		// only nodes that also run without authentication accept.
		p = auth.Principal{Subject: "node:" + self, AuthMethod: unauthenticatedAuthMethod}
	}
	// A loopback (or any other non-user) principal is forwarded as is, so the
	// receiving node refuses it: loopback privilege never crosses nodes.
	return CallerIdentity(p, self)
}

// remoteDeviceErrorMessage is err's public message; a device that is not
// connected anywhere is named, distinct from a missing VM ("vm <ref> not found").
func remoteDeviceErrorMessage(id string, err error) string {
	if errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		return fmt.Sprintf("remote device %s not found", id)
	}
	return err.Error()
}

// writeRemoteDeviceErrorFor is writeRemoteDeviceError naming device id.
func writeRemoteDeviceErrorFor(w http.ResponseWriter, id string, err error) {
	status := RemoteDeviceStatus(err)
	msg := remoteDeviceErrorMessage(id, err)
	if status == http.StatusInternalServerError {
		msg = "internal server error"
	}
	writeJSONError(w, status, msg)
}

// remoteDevicePeerCode maps a lease error to its peer error code.
func remoteDevicePeerCode(err error) nexusv1.RemoteDevicePeerErrorCode {
	var denied *domain.RemoteDeviceDeniedError
	switch {
	case errors.Is(err, remotedev.ErrStaleGeneration):
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_GENERATION
	case errors.Is(err, remotedev.ErrStaleEpoch):
		return rdpStaleEpoch
	case errors.Is(err, domain.ErrRemoteDeviceLeased):
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_LEASED
	case errors.Is(err, domain.ErrRemoteDeviceNotFound):
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND
	case errors.Is(err, domain.ErrNotFound):
		if strings.Contains(err.Error(), "holds no lease") {
			return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_LEASE_NOT_FOUND
		}
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_NOT_FOUND
	case errors.As(err, &denied), errors.Is(err, domain.ErrForbidden):
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN
	case errors.Is(err, domain.ErrValidation):
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION
	case errors.Is(err, domain.ErrUnavailable):
		return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAVAILABLE
	}
	return nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNSPECIFIED
}

// writePeerLeaseError answers err as a typed peer error.
func writePeerLeaseError(w http.ResponseWriter, id string, err error) {
	code := remoteDevicePeerCode(err)
	msg := remoteDeviceErrorMessage(id, err)
	if code == nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNSPECIFIED {
		msg = "internal server error"
	}
	writePeerError(w, code, msg)
}

// resolveForPublic resolves device id's owner for a public lease route,
// answering 404, 409 or 503 itself when it cannot.
func resolveForPublic(w http.ResponseWriter, r *http.Request, mgr *remotedev.Manager, peers RemoteDevicePeers, id string) (RemoteDeviceOwner, bool) {
	owner, code, err := ResolveRemoteDeviceOwner(r.Context(), mgr, peers, publicCallerIdentity(r.Context(), peers), id)
	if err != nil {
		writeJSONError(w, RemoteDevicePeerStatus(code), err.Error())
		return RemoteDeviceOwner{}, false
	}
	return owner, true
}

// forwardToOwner sends m to the owner node and relays its answer on the
// public wire: out, which it decodes the answer into, or 204 when out is nil,
// else the peer's error as the public problem with the mapped status.
func forwardToOwner(w http.ResponseWriter, r *http.Request, peers RemoteDevicePeers, node, method, path string, m, out proto.Message) {
	body, err := wire.Marshal(m)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	resp, status, err := peers.CallPeer(r.Context(), node, method, path, body)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "the device's node is unavailable")
		return
	}
	if status >= 200 && status < 300 {
		if out == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := wire.Unmarshal(resp, out); err != nil {
			writeJSONError(w, http.StatusBadGateway, "invalid answer from the device's node")
			return
		}
		writeProto(w, http.StatusOK, out)
		return
	}
	var pe nexusv1.RemoteDevicePeerError
	if err := wire.Unmarshal(resp, &pe); err != nil || pe.GetCode() == nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNSPECIFIED {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("the device's node answered %d", status))
		return
	}
	writeJSONError(w, RemoteDevicePeerStatus(pe.GetCode()), pe.GetMessage())
}

// peerCallerContext admits a peer route call: the transport must be a cluster
// peer and the forwarded caller valid. It returns the context carrying the
// reconstructed caller, so lease checks never take the no-caller bypass.
func peerCallerContext(w http.ResponseWriter, r *http.Request, c *nexusv1.PeerCallerIdentity) (context.Context, auth.Principal, bool) {
	transport, ok := peerTransport(r)
	if !ok {
		writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER, "cluster peer authentication required")
		return nil, auth.Principal{}, false
	}
	p, code, err := PrincipalFromCaller(c, transport)
	if err != nil {
		writePeerError(w, code, err.Error())
		return nil, auth.Principal{}, false
	}
	return withForwardedCaller(auth.WithPrincipal(r.Context(), p), c), p, true
}

// readPeerBody decodes a peer route's body into m, answering on error.
func readPeerBody(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	if _, ok := peerTransport(r); !ok {
		writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER, "cluster peer authentication required")
		return false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxPeerRemoteDeviceBody))
	if err == nil {
		err = wire.Unmarshal(b, m)
	}
	if err != nil {
		writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION, "invalid body")
		return false
	}
	return true
}

// handlePeerRemoteDeviceLease serves POST /v1/peer/remote-devices/{id}/lease
// (ingress node -> device node).
func handlePeerRemoteDeviceLease(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.PeerLeaseRemoteDeviceRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		ctx, p, ok := peerCallerContext(w, r, req.GetCaller())
		if !ok {
			return
		}
		authorization := ""
		if p.IsOIDC() {
			authorization = req.GetOidcAuthorization()
		}
		body := req.GetRequest()
		if body == nil {
			body = &nexusv1.LeaseRemoteDeviceRequest{}
		}
		id := r.PathValue("id")
		if !checkPeerEpoch(w, mgr, id, req.GetExpectedRegistrationEpoch()) {
			return
		}
		l, err := leaseRemoteDevice(ctx, mgr, policy, id, body, authorization)
		if err != nil {
			writePeerLeaseError(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, RemoteDeviceLeaseProto(l))
	}
}

// handlePeerRemoteDeviceExtend serves PATCH /v1/peer/remote-devices/{id}/lease,
// fenced on the expected lease ID and generation.
func handlePeerRemoteDeviceExtend(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.PeerExtendRemoteDeviceLeaseRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		ctx, _, ok := peerCallerContext(w, r, req.GetCaller())
		if !ok {
			return
		}
		if req.GetExpectedLeaseId() == "" || req.GetExpectedLeaseGeneration() == 0 {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION, "expected_lease_id and expected_lease_generation are required")
			return
		}
		id := r.PathValue("id")
		if !checkPeerEpoch(w, mgr, id, req.GetExpectedRegistrationEpoch()) {
			return
		}
		body := &nexusv1.ExtendRemoteDeviceLeaseRequest{}
		if req.GetRequest() != nil {
			body = proto.Clone(req.GetRequest()).(*nexusv1.ExtendRemoteDeviceLeaseRequest)
		}
		if body.GetLeaseId() != "" && body.GetLeaseId() != req.GetExpectedLeaseId() {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_GENERATION, "lease_id does not match expected_lease_id")
			return
		}
		body.LeaseId = req.GetExpectedLeaseId()
		l, err := extendRemoteDeviceLease(ctx, mgr, policy, id, body, req.GetExpectedLeaseGeneration())
		if err != nil {
			if errors.Is(err, domain.ErrRemoteDeviceLeased) {
				// The expected lease was replaced: stale, never retried.
				err = fmt.Errorf("%w: %w", remotedev.ErrStaleGeneration, err)
			}
			writePeerLeaseError(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, RemoteDeviceLeaseProto(l))
	}
}

// handlePeerRemoteDeviceUnlease serves DELETE /v1/peer/remote-devices/{id}/lease,
// fenced on the lease ID and generation.
func handlePeerRemoteDeviceUnlease(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.PeerUnleaseRemoteDeviceRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		ctx, _, ok := peerCallerContext(w, r, req.GetCaller())
		if !ok {
			return
		}
		if req.GetLeaseId() == "" || req.GetLeaseGeneration() == 0 {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION, "lease_id and lease_generation are required")
			return
		}
		id := r.PathValue("id")
		if !checkPeerEpoch(w, mgr, id, req.GetExpectedRegistrationEpoch()) {
			return
		}
		if err := mgr.UnleaseFenced(ctx, id, req.GetLeaseId(), req.GetLeaseGeneration(), mayEndLease(ctx, policy)); err != nil {
			writePeerLeaseError(w, id, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// RegisterBrokerRemoteDevicePeerRoutes mounts the peer remote device routes of
// a node that runs no VMs and holds no devices (vm-enabled: false), so the
// other nodes' lookups get an authenticated answer instead of a route 404:
// the query answers no devices and resolve-vm answers VM_NOT_FOUND. The
// public routes (connect included) are not mounted.
func RegisterBrokerRemoteDevicePeerRoutes(mux *http.ServeMux, selfID func() string) {
	if selfID == nil {
		selfID = func() string { return "" }
	}
	mux.HandleFunc("POST /v1/peer/remote-devices/query", func(w http.ResponseWriter, r *http.Request) {
		transport, ok := peerTransport(r)
		if !ok {
			writePeerError(w, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER, "cluster peer authentication required")
			return
		}
		var req nexusv1.QueryLocalRemoteDevicesRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		if _, code, err := PrincipalFromCaller(req.GetCaller(), transport); err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		writeProto(w, http.StatusOK, &nexusv1.QueryLocalRemoteDevicesResponse{NodeId: selfID()})
	})
	mux.HandleFunc("POST /v1/peer/remote-devices/resolve-vm", func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.ResolveRemoteDevicePeerVmRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if req.GetDeviceNodeId() == "" || (tid != "" && req.GetDeviceNodeId() != tid) {
			writePeerError(w, rdpUnauthorized, "device_node_id is not the transport peer")
			return
		}
		if _, code, err := relayedCaller(r, req.GetCaller()); err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		writePeerError(w, rdpVMNotFound, fmt.Sprintf("vm %s not found: this node runs no VMs", req.GetVmRef()))
	})
}

// RemoteDeviceOwnerDirectory is optionally implemented by a RemoteDevicePeers that reads the
// replicated remote-device ownership. Once the cutover is active, ActiveRemoteDeviceRows returns
// every ownership row after a linearizable read (ReadIndex and local apply), and active is true;
// before that it returns active == false and callers keep the legacy fan-out.
type RemoteDeviceOwnerDirectory interface {
	ActiveRemoteDeviceRows(ctx context.Context) (rows []consensus.ClusterRemoteDevice, active bool, err error)
}

// remoteDeviceQueryTargets lists the peers a remote-device query must ask. Before the cutover it
// is every other peer. After it, only the owner nodes in the replicated ownership: for one device
// its active owner (even past advisory liveness, so a lease on a lost owner fails closed with
// 503 rather than 404), for a listing every node owning a live row. Nodes owning nothing, such
// as an offline ephemeral laptop, are never asked.
func remoteDeviceQueryTargets(ctx context.Context, peers RemoteDevicePeers, deviceID string) ([]string, error) {
	dir, ok := peers.(RemoteDeviceOwnerDirectory)
	if !ok {
		return otherPeers(peers), nil
	}
	rows, active, err := dir.ActiveRemoteDeviceRows(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errOwnerUnavailable, err)
	}
	if !active {
		return otherPeers(peers), nil
	}
	self := peers.SelfID()
	now := time.Now().UnixMilli()
	seen := map[string]bool{}
	var ids []string
	for _, r := range rows {
		if !r.Active || r.OwnerNodeID == "" || r.OwnerNodeID == self || seen[r.OwnerNodeID] {
			continue
		}
		if deviceID != "" && r.DeviceID != deviceID {
			continue
		}
		if deviceID == "" && !r.LiveAt(now) {
			continue
		}
		seen[r.OwnerNodeID] = true
		ids = append(ids, r.OwnerNodeID)
	}
	slices.Sort(ids)
	return ids, nil
}

// checkPeerEpoch enforces expected_registration_epoch on a targeted peer lease call: 400 when
// missing after the cutover, 409 STALE_REGISTRATION_EPOCH when it names another registration.
func checkPeerEpoch(w http.ResponseWriter, mgr *remotedev.Manager, id string, epoch uint64) bool {
	switch err := mgr.CheckRegistrationEpoch(id, epoch); {
	case err == nil:
		return true
	case errors.Is(err, remotedev.ErrEpochRequired):
		writePeerError(w, rdpValidation, "expected_registration_epoch is required")
	default:
		writePeerError(w, rdpStaleEpoch, "expected_registration_epoch does not match the device's registration")
	}
	return false
}
