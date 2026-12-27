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

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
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
	// PostPeer sends body to peer's path and returns the answer's body and status.
	PostPeer(ctx context.Context, peer, path string, body []byte) ([]byte, int, error)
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
		nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_EXPIRED:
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
// use the peer-only routes: a cluster peer (cluster:peers mTLS or the peer
// token). With auth disabled (no principal) or on loopback, any caller may.
// OIDC users, agent certificates and API keys may not.
func peerTransport(r *http.Request) (auth.Principal, bool) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		return auth.Principal{}, true
	}
	if p.IsClusterPeer() || p.AuthMethod == "loopback" {
		return p, true
	}
	return p, false
}

// transportPeerID is the authenticated node ID of the transport peer, empty
// when the transport does not name one (auth disabled, loopback, peer token).
func transportPeerID(p auth.Principal) string {
	if p.AuthMethod == "mtls" {
		return p.PeerID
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
	if c == nil || strings.TrimSpace(c.GetSubject()) == "" || strings.TrimSpace(c.GetAuthMethod()) == "" {
		return auth.Principal{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN, fmt.Errorf("%w: caller subject and auth_method are required", errForwardedCaller)
	}
	if c.GetAuthMethod() == "loopback" {
		return auth.Principal{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN, fmt.Errorf("%w: a loopback caller cannot be forwarded", errForwardedCaller)
	}
	if id := transportPeerID(transport); id != "" && c.GetOriginNodeId() != id {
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
		if l := d.GetLease(); l != nil {
			rec.ActiveLeaseId = l.GetLeaseId()
		}
		out = append(out, rec)
	}
	return out
}

// handlePeerRemoteDeviceQuery serves POST /v1/peer/remote-devices/query: this
// node's own devices only (single hop, never recurses to other peers).
func handlePeerRemoteDeviceQuery(mgr *remotedev.Manager, selfID func() string) http.HandlerFunc {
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
		if _, code, err := PrincipalFromCaller(req.GetCaller(), transport); err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		writeProto(w, http.StatusOK, &nexusv1.QueryLocalRemoteDevicesResponse{
			NodeId:  selfID(),
			Devices: localRemoteDeviceRecords(mgr, selfID(), req.GetDeviceId()),
		})
	}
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
	ids := peers.Peers()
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
			resp, status, err := peers.PostPeer(ctx, id, "/v1/peer/remote-devices/query", body)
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
// one claimant is ambiguous (never pick the first); any failed peer query
// fails closed (never a guessed owner or a false not found).
func ResolveRemoteDeviceOwner(ctx context.Context, mgr *remotedev.Manager, peers RemoteDevicePeers, caller *nexusv1.PeerCallerIdentity, deviceID string) (RemoteDeviceOwner, nexusv1.RemoteDevicePeerErrorCode, error) {
	var owners []RemoteDeviceOwner
	selfID := ""
	if peers != nil {
		selfID = peers.SelfID()
	}
	for _, rec := range localRemoteDeviceRecords(mgr, selfID, deviceID) {
		owners = append(owners, RemoteDeviceOwner{Local: true, NodeID: selfID, Record: rec})
	}
	if peers != nil {
		for _, res := range queryPeerRemoteDevices(ctx, peers, caller, deviceID) {
			if res.err != nil {
				return RemoteDeviceOwner{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAVAILABLE, fmt.Errorf("%w (%s)", errOwnerUnavailable, res.peer)
			}
			for _, rec := range res.devices {
				if rec.GetDevice().GetId() == deviceID {
					owners = append(owners, RemoteDeviceOwner{NodeID: rec.GetOwnerNodeId(), Record: rec})
				}
			}
		}
	}
	switch len(owners) {
	case 0:
		return RemoteDeviceOwner{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND, fmt.Errorf("remote device %s not found", deviceID)
	case 1:
		return owners[0], 0, nil
	}
	return RemoteDeviceOwner{}, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_AMBIGUOUS_DEVICE, fmt.Errorf("%w: %s", errAmbiguousDevice, deviceID)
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

// publicCallerIdentity is the forwarded identity of the public route's caller.
// Client-supplied forwarding headers are never consulted.
func publicCallerIdentity(ctx context.Context, peers RemoteDevicePeers) *nexusv1.PeerCallerIdentity {
	self := ""
	if peers != nil {
		self = peers.SelfID()
	}
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok || p.AuthMethod == "loopback" {
		// Auth disabled or local: forward as this node itself.
		p = auth.Principal{Subject: "node:" + self, AuthMethod: "node"}
	}
	return CallerIdentity(p, self)
}
