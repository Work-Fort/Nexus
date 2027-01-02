// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// maxSessionGrantsBody bounds the body of PUT .../session-grants. The number of
// grants has no limit of its own; this leaves room to forward any accepted body
// to the device's node with its caller.
const maxSessionGrantsBody = maxPeerRemoteDeviceBody - 256<<10

// Kinds of a session grantee.
const (
	granteeAgent = "agent"
	granteeTeam  = "team"
)

func sessionGrantsProto(d domain.RemoteDevice, g domain.SessionDeviceGrants) *nexusv1.RemoteDeviceSessionGrants {
	out := &nexusv1.RemoteDeviceSessionGrants{DeviceId: d.ID, Kind: d.Kind, Serial: d.Serial,
		Grants: make([]*nexusv1.RemoteDeviceSessionGrantee, 0, len(g.AgentIDs)+len(g.TeamIDs))}
	for _, id := range g.AgentIDs {
		out.Grants = append(out.Grants, &nexusv1.RemoteDeviceSessionGrantee{Kind: granteeAgent, Id: id})
	}
	for _, id := range g.TeamIDs {
		out.Grants = append(out.Grants, &nexusv1.RemoteDeviceSessionGrantee{Kind: granteeTeam, Id: id})
	}
	return out
}

// sessionGrantsFromProto refuses a grantee of an unknown kind or without an ID,
// rather than leaving it out of the list.
func sessionGrantsFromProto(grants []*nexusv1.RemoteDeviceSessionGrantee) (domain.SessionDeviceGrants, error) {
	var g domain.SessionDeviceGrants
	for i, e := range grants {
		id := strings.TrimSpace(e.GetId())
		if id == "" {
			return g, fmt.Errorf("grants[%d]: id is required: %w", i, domain.ErrValidation)
		}
		switch e.GetKind() {
		case granteeAgent:
			g.AgentIDs = append(g.AgentIDs, id)
		case granteeTeam:
			g.TeamIDs = append(g.TeamIDs, id)
		default:
			return g, fmt.Errorf("grants[%d]: kind %q: \"agent\" or \"team\": %w", i, e.GetKind(), domain.ErrValidation)
		}
	}
	return g, nil
}

// ownsDevice returns the check that ctx's caller owns a device. No capability
// stands in for it. Without authentication (also as another node without it
// forwards it, which only a node without it accepts) and over loopback there is
// no caller to compare, so it is nil, as for leases.
func ownsDevice(ctx context.Context) func(owner string) bool {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok || p.AuthMethod == "loopback" || p.AuthMethod == unauthenticatedAuthMethod {
		return nil
	}
	return func(owner string) bool { return p.Subject != "" && p.Subject == owner }
}

func handleGetSessionGrants(mgr *remotedev.Manager, peers RemoteDevicePeers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if peers != nil {
			owner, ok := resolveForPublic(w, r, mgr, peers, id)
			if !ok {
				return
			}
			if !owner.Local {
				// A POST: a GET has no body for the caller.
				forwardToOwner(w, r, peers, owner.NodeID, http.MethodPost, "/v1/peer/remote-devices/"+url.PathEscape(id)+"/session-grants/query",
					&nexusv1.PeerGetRemoteDeviceSessionGrantsRequest{Caller: publicCallerIdentity(r.Context(), peers),
						ExpectedRegistrationEpoch: owner.Record.GetRegistrationEpoch()}, &nexusv1.RemoteDeviceSessionGrants{})
				return
			}
		}
		d, g, err := mgr.SessionGrants(id, ownsDevice(r.Context()))
		if err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, sessionGrantsProto(d, g))
	}
}

func handlePutSessionGrants(mgr *remotedev.Manager, peers RemoteDevicePeers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSessionGrantsBody))
		if err != nil {
			status := http.StatusBadRequest
			if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			writeJSONError(w, status, "read body: "+err.Error())
			return
		}
		// An empty body is no list: clearing it takes an explicit {}.
		var body nexusv1.PutRemoteDeviceSessionGrantsRequest
		if err := wire.Unmarshal(raw, &body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "body: "+err.Error())
			return
		}
		id := r.PathValue("id")
		grants, err := sessionGrantsFromProto(body.GetGrants())
		if err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		if peers != nil {
			owner, ok := resolveForPublic(w, r, mgr, peers, id)
			if !ok {
				return
			}
			if !owner.Local {
				forwardToOwner(w, r, peers, owner.NodeID, http.MethodPut, "/v1/peer/remote-devices/"+url.PathEscape(id)+"/session-grants",
					&nexusv1.PeerPutRemoteDeviceSessionGrantsRequest{Caller: publicCallerIdentity(r.Context(), peers), Request: &body,
						ExpectedRegistrationEpoch: owner.Record.GetRegistrationEpoch()}, &nexusv1.RemoteDeviceSessionGrants{})
				return
			}
		}
		d, g, err := mgr.PutSessionGrants(id, 0, grants, body.GetNotifyDirect(), ownsDevice(r.Context()))
		if err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, sessionGrantsProto(d, g))
	}
}

// handlePeerGetSessionGrants serves POST
// /v1/peer/remote-devices/{id}/session-grants/query (ingress node -> device node).
func handlePeerGetSessionGrants(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.PeerGetRemoteDeviceSessionGrantsRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		ctx, _, ok := peerCallerContext(w, r, req.GetCaller())
		if !ok {
			return
		}
		id := r.PathValue("id")
		if !checkPeerEpoch(w, mgr, id, req.GetExpectedRegistrationEpoch()) {
			return
		}
		d, g, err := mgr.SessionGrants(id, ownsDevice(ctx))
		if err != nil {
			writePeerLeaseError(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, sessionGrantsProto(d, g))
	}
}

// handlePeerPutSessionGrants serves PUT
// /v1/peer/remote-devices/{id}/session-grants (ingress node -> device node).
func handlePeerPutSessionGrants(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.PeerPutRemoteDeviceSessionGrantsRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		ctx, _, ok := peerCallerContext(w, r, req.GetCaller())
		if !ok {
			return
		}
		if req.GetRequest() == nil {
			writePeerError(w, rdpValidation, "request is required")
			return
		}
		id := r.PathValue("id")
		grants, err := sessionGrantsFromProto(req.GetRequest().GetGrants())
		if err != nil {
			writePeerLeaseError(w, id, err)
			return
		}
		if !checkPeerEpoch(w, mgr, id, req.GetExpectedRegistrationEpoch()) {
			return
		}
		// The epoch is compared again in one step with the change.
		d, g, err := mgr.PutSessionGrants(id, req.GetExpectedRegistrationEpoch(), grants, req.GetRequest().GetNotifyDirect(), ownsDevice(ctx))
		if err != nil {
			writePeerLeaseError(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, sessionGrantsProto(d, g))
	}
}

// answerStandingQuery answers the query a node makes on its own, for the
// identity one of its running VMs runs as: who may use one session-only device,
// so that it asks for the device only when it may have it. It tells about no
// other device and no lease.
func answerStandingQuery(w http.ResponseWriter, mgr *remotedev.Manager, transport auth.Principal, selfID string, req *nexusv1.QueryLocalRemoteDevicesRequest) {
	c := req.GetCaller()
	if tid := transportPeerID(transport); tid != "" && c.GetOriginNodeId() != tid {
		writePeerError(w, rdpUnauthorized, "origin_node_id is not the transport peer")
		return
	}
	if c.GetSubject() == "" || len(c.GetCredentialScopes()) > 0 || req.GetDeviceId() == "" {
		writePeerError(w, rdpForbidden, "a standing-grant query is for one identity and one device")
		return
	}
	if !checkPeerEpoch(w, mgr, req.GetDeviceId(), req.GetExpectedRegistrationEpoch()) {
		return
	}
	out := &nexusv1.QueryLocalRemoteDevicesResponse{NodeId: selfID}
	for _, rec := range localRemoteDeviceRecords(mgr, selfID, req.GetDeviceId()) {
		if !rec.GetDevice().GetSessionOnly() {
			continue
		}
		rec.ActiveLeaseId, rec.ActiveLeaseGeneration, rec.Device.Lease = "", 0, nil
		// Gone meanwhile: absent, which allows nobody.
		if d, g, err := mgr.SessionGrants(rec.GetDevice().GetId(), nil); err == nil {
			rec.SessionGrants = sessionGrantsProto(d, g)
		}
		out.Devices = append(out.Devices, rec)
	}
	writeProto(w, http.StatusOK, out)
}

var _ remotedev.SessionGrantReader = (*PeerCrossNodeAttacher)(nil)

// SessionGrants implements remotedev.SessionGrantReader over POST
// /v1/peer/remote-devices/query. Without a list in the answer nobody is allowed.
func (a *PeerCrossNodeAttacher) SessionGrants(ctx context.Context, c remotedev.CrossNodeCandidate, principal string) (domain.SessionDeviceGrants, error) {
	var resp nexusv1.QueryLocalRemoteDevicesResponse
	if err := callPeerProto(ctx, a.Peers, c.NodeID, http.MethodPost, "/v1/peer/remote-devices/query", &nexusv1.QueryLocalRemoteDevicesRequest{
		Caller: standingGrantCaller(principal, a.Peers.SelfID()), DeviceId: c.DeviceID, ExpectedRegistrationEpoch: c.RegistrationEpoch}, &resp); err != nil {
		return domain.SessionDeviceGrants{}, err
	}
	for _, rec := range resp.GetDevices() {
		if d := rec.GetDevice(); d.GetId() == c.DeviceID && d.GetSessionOnly() {
			return sessionGrantsFromProto(rec.GetSessionGrants().GetGrants())
		}
	}
	return domain.SessionDeviceGrants{}, nil
}
