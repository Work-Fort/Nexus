// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/artifacts"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/misetasks"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterClusterControl mounts Phase 6.2 node governance, consensus, gossip, scheduling
// preview, RDMA, build-group, Go build cache, and OCI artifact routes onto mux.
func RegisterClusterControl(
	mux *http.ServeMux,
	svc *service.Service,
	raftNode *consensus.RaftNode,
	gossip *consensus.ObservationalStore,
	goCache http.Handler,
) {
	RegisterClusterControlWithTransport(mux, svc, raftNode, gossip, goCache, nil)
}

// RegisterClusterControlWithTransport mounts Phase 6.2 cluster routes using peerTransport when
// forwarding mutating cluster/admin routes to the Raft leader.
func RegisterClusterControlWithTransport(
	mux *http.ServeMux,
	svc *service.Service,
	raftNode *consensus.RaftNode,
	gossip *consensus.ObservationalStore,
	goCache http.Handler,
	peerTransport http.RoundTripper,
) {
	RegisterClusterControlWithAuthority(mux, svc, raftNode, gossip, goCache, peerTransport, nil)
}

// RegisterClusterControlWithAuthority is RegisterClusterControlWithTransport with the admin-tier
// authority that guards the runtime policy and API key admin routes (delegated operations admins
// versus protected super-admins).
func RegisterClusterControlWithAuthority(
	mux *http.ServeMux,
	svc *service.Service,
	raftNode *consensus.RaftNode,
	gossip *consensus.ObservationalStore,
	goCache http.Handler,
	peerTransport http.RoundTripper,
	authority *auth.AdminAuthority,
) {
	cc := &clusterControlAPI{svc: svc}
	mux.HandleFunc("GET /v1/node/status", cc.nodeStatus)
	mux.HandleFunc("POST /v1/node/lend", cc.lendMemory)
	mux.HandleFunc("POST /v1/node/reclaim", cc.reclaimMemory)
	mux.HandleFunc("POST /v1/node/taints", cc.setTaints)
	mux.HandleFunc("POST /v1/node/cordon", cc.setCordon)
	mux.HandleFunc("POST /v1/node/drain", cc.drain)
	mux.HandleFunc("POST /v1/node/evacuate", cc.evacuate)
	mux.HandleFunc("POST /v1/node/link-mode", cc.setLinkMode)
	mux.HandleFunc("GET /v1/node/logs", cc.nodeLogs)
	mux.HandleFunc("GET /v1/node/telemetry", cc.nodeTelemetry)
	mux.HandleFunc("GET /v1/cluster/consensus", cc.consensusStatus)
	mux.HandleFunc("GET /v1/cluster/state", cc.clusterState)
	mux.Handle("POST /v1/cluster/members", LeaderForward(http.HandlerFunc(cc.addMember), raftNode, peerTransport))
	mux.Handle("DELETE /v1/cluster/members/{id}", LeaderForward(http.HandlerFunc(cc.removeMember), raftNode, peerTransport))
	mux.Handle("POST /v1/cluster/sync", LeaderForward(http.HandlerFunc(cc.syncState), raftNode, peerTransport))
	mux.HandleFunc("POST /v1/cluster/schedule-preview", cc.schedulePreview)
	mux.HandleFunc("GET /v1/rdma/ports", cc.rdmaPorts)
	mux.HandleFunc("GET /v1/cluster/links", cc.clusterLinks)
	mux.HandleFunc("POST /v1/rdma/gangs", cc.startGang)
	mux.HandleFunc("DELETE /v1/rdma/gangs/{id}", cc.stopGang)
	mux.HandleFunc("POST /v1/build-groups/plan", cc.planBuildGroup)
	mux.HandleFunc("GET /v1/build-groups/{id}", cc.getBuildGroup)
	mux.HandleFunc("POST /v1/artifacts/oci/push", cc.pushOCI)
	mux.HandleFunc("POST /v1/artifacts/oci/pull", cc.pullOCI)
	mux.HandleFunc("GET /v1/storage/nfs", cc.nfsStatus)
	mux.HandleFunc("POST /v1/storage/nfs/mount", cc.nfsMount)
	mux.HandleFunc("POST /v1/storage/nfs/unmount", cc.nfsUnmount)
	RegisterImages(mux, svc)
	RegisterConfigStore(mux, svc)
	RegisterBundles(mux, svc)
	RegisterAdminKeysWithAuthority(mux, svc, raftNode, peerTransport, authority)
	RegisterAdminPolicyWithTransport(mux, svc, raftNode, peerTransport, authority)
	RegisterAdminWebhooks(mux, svc)

	if raftNode != nil {
		mux.Handle("/v1/raft/msg", raftNode.Handler())
	}
	if gossip != nil {
		mux.Handle("/v1/gossip/", gossip.Handler())
	}
	if goCache != nil {
		mux.Handle("/v1/cache/", goCache)
	}
}

type clusterControlAPI struct{ svc *service.Service }

func (a *clusterControlAPI) nodeStatus(rw http.ResponseWriter, r *http.Request) {
	writeJSON(rw, http.StatusOK, a.svc.NodeStatus(r.Context()))
}

func (a *clusterControlAPI) lendMemory(rw http.ResponseWriter, r *http.Request) {
	st, err := a.svc.LendMemory(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, st)
}

func (a *clusterControlAPI) reclaimMemory(rw http.ResponseWriter, r *http.Request) {
	st, err := a.svc.ReclaimMemory(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, st)
}

func (a *clusterControlAPI) setTaints(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Taints []domain.Taint `json:"taints"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid taint payload", err.Error())
		return
	}
	if err := a.svc.SetNodeTaints(r.Context(), body.Taints); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, a.svc.NodeStatus(r.Context()).Schedule)
}

func (a *clusterControlAPI) setCordon(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Cordoned bool `json:"cordoned"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid cordon payload", err.Error())
		return
	}
	if err := a.svc.SetNodeCordon(r.Context(), body.Cordoned); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, a.svc.NodeStatus(r.Context()).Schedule)
}

func (a *clusterControlAPI) drain(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetNode      string                  `json:"target_node"`
		PreferredTarget string                  `json:"preferred_target"`
		Execute         bool                    `json:"execute"`
		Candidates      []domain.DrainCandidate `json:"candidates"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			problem(rw, http.StatusBadRequest, "invalid drain payload", err.Error())
			return
		}
	}
	plan, err := a.svc.DrainNodeWithOptions(r.Context(), body.TargetNode, body.Candidates, body.Execute, body.PreferredTarget)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, plan)
}

func (a *clusterControlAPI) evacuate(rw http.ResponseWriter, r *http.Request) {
	var body service.EvacuateRequest
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			problem(rw, http.StatusBadRequest, "invalid evacuate payload", err.Error())
			return
		}
	}
	res, err := a.svc.EvacuateNode(r.Context(), body)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

func (a *clusterControlAPI) setLinkMode(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid link-mode payload", err.Error())
		return
	}
	st, err := a.svc.SetLinkMode(body.Mode)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, st)
}

func (a *clusterControlAPI) nodeLogs(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	lines := 0
	if raw := strings.TrimSpace(q.Get("lines")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			problem(rw, http.StatusBadRequest, "invalid lines parameter", "lines must be a positive integer")
			return
		}
		lines = n
	}
	res, err := a.svc.NodeLogs(r.Context(), q.Get("source"), q.Get("unit"), q.Get("priority"), lines)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

func (a *clusterControlAPI) nodeTelemetry(rw http.ResponseWriter, r *http.Request) {
	writeJSON(rw, http.StatusOK, a.svc.HostTelemetry(r.Context()))
}

func (a *clusterControlAPI) consensusStatus(rw http.ResponseWriter, _ *http.Request) {
	writeJSON(rw, http.StatusOK, a.svc.ConsensusStatus())
}

func (a *clusterControlAPI) clusterState(rw http.ResponseWriter, _ *http.Request) {
	snap, err := a.svc.ClusterState()
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, snap)
}

func (a *clusterControlAPI) addMember(rw http.ResponseWriter, r *http.Request) {
	var body consensus.PeerConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid cluster member payload", err.Error())
		return
	}
	peers, err := a.svc.AddClusterMember(r.Context(), body)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"members": peers})
}

func (a *clusterControlAPI) removeMember(rw http.ResponseWriter, r *http.Request) {
	peers, err := a.svc.RemoveClusterMember(r.Context(), r.PathValue("id"))
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"members": peers})
}

func (a *clusterControlAPI) syncState(rw http.ResponseWriter, r *http.Request) {
	var cmd consensus.CoordinationCommand
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&cmd); err != nil {
		problem(rw, http.StatusBadRequest, "invalid cluster sync payload", err.Error())
		return
	}
	idx, err := a.svc.ProposeClusterSync(r.Context(), cmd)
	var conflict *consensus.ConflictError
	if errors.As(err, &conflict) {
		writeJSON(rw, http.StatusConflict, conflict)
		return
	}
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"commit_index": idx})
}

func (a *clusterControlAPI) schedulePreview(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Request domain.ScheduleRequest `json:"request"`
		Nodes   []domain.NodeCapacity  `json:"nodes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid schedule preview payload", err.Error())
		return
	}
	writeJSON(rw, http.StatusOK, a.svc.SchedulePreview(body.Request, body.Nodes))
}

func (a *clusterControlAPI) rdmaPorts(rw http.ResponseWriter, r *http.Request) {
	ports, err := a.svc.RDMAPorts(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ports": ports})
}

// clusterLinks answers the configured link graph with live RDMA health overlaid, and every
// node's last published RDMA port observation.
func (a *clusterControlAPI) clusterLinks(rw http.ResponseWriter, r *http.Request) {
	writeJSON(rw, http.StatusOK, map[string]any{
		"links":        a.svc.EffectiveClusterLinks(r.Context()),
		"observations": a.svc.RDMAObservations(),
	})
}

func (a *clusterControlAPI) startGang(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Spec      domain.RDMAGangSpec                 `json:"spec"`
		Inventory map[string]rootdomain.HostInventory `json:"inventory"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid rdma gang payload", err.Error())
		return
	}
	active, err := a.svc.StartRDMAGang(r.Context(), body.Spec, body.Inventory)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, active)
}

func (a *clusterControlAPI) stopGang(rw http.ResponseWriter, r *http.Request) {
	if err := a.svc.StopRDMAGang(r.Context(), r.PathValue("id")); err != nil {
		controlError(rw, err)
		return
	}
	rw.WriteHeader(http.StatusNoContent)
}

func (a *clusterControlAPI) planBuildGroup(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		GroupID        string                `json:"group_id"`
		Owner          string                `json:"owner"`
		RepoURL        string                `json:"repo_url"`
		Commit         string                `json:"commit"`
		ToolchainImage string                `json:"toolchain_image"`
		Dir            string                `json:"dir"`
		Tasks          []domain.MiseTaskNode `json:"tasks"`
		TargetTasks    []string              `json:"target_tasks"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid build group payload", err.Error())
		return
	}
	tasks := body.Tasks
	if len(tasks) == 0 && strings.TrimSpace(body.Dir) != "" {
		g, err := (&misetasks.Discoverer{}).Discover(r.Context(), body.Dir)
		if err != nil {
			controlError(rw, err)
			return
		}
		names := make([]string, 0, len(g.Tasks))
		for k := range g.Tasks {
			names = append(names, k)
		}
		sort.Strings(names)
		tasks = make([]domain.MiseTaskNode, 0, len(names))
		for _, k := range names {
			tasks = append(tasks, g.Tasks[k])
		}
	}
	plan, sum, err := a.svc.PlanBuildGroup(domain.JobGroupSpec{
		GroupID:        body.GroupID,
		Owner:          body.Owner,
		RepoURL:        body.RepoURL,
		Commit:         body.Commit,
		ToolchainImage: body.ToolchainImage,
		Tasks:          tasks,
		TargetTasks:    body.TargetTasks,
	})
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, map[string]any{
		"plan":    plan,
		"summary": sum,
	})
}

func (a *clusterControlAPI) getBuildGroup(rw http.ResponseWriter, r *http.Request) {
	sum, ok := a.svc.GetBuildGroup(r.PathValue("id"))
	if !ok {
		problem(rw, http.StatusNotFound, "build group not found", "no build group with that id")
		return
	}
	writeJSON(rw, http.StatusOK, sum)
}

func (a *clusterControlAPI) pushOCI(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Repo  string `json:"repo"`
		Tag   string `json:"tag"`
		Files []struct {
			Name       string `json:"name"`
			MediaType  string `json:"media_type"`
			DataBase64 string `json:"data_base64"`
			Data       string `json:"data"`
		} `json:"files"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid oci push payload", err.Error())
		return
	}
	files := make([]artifacts.ArtifactFile, 0, len(body.Files))
	for _, f := range body.Files {
		var raw []byte
		if f.DataBase64 != "" {
			dec, err := base64.StdEncoding.DecodeString(f.DataBase64)
			if err != nil {
				problem(rw, http.StatusBadRequest, "invalid base64 file content", err.Error())
				return
			}
			raw = dec
		} else {
			raw = []byte(f.Data)
		}
		files = append(files, artifacts.ArtifactFile{
			Name:      f.Name,
			MediaType: f.MediaType,
			Data:      raw,
		})
	}
	dgst, err := a.svc.PushOCIArtifact(r.Context(), body.Repo, body.Tag, files)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, map[string]string{"digest": dgst})
}

func (a *clusterControlAPI) pullOCI(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Repo string `json:"repo"`
		Ref  string `json:"ref"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid oci pull payload", err.Error())
		return
	}
	files, err := a.svc.PullOCIArtifact(r.Context(), body.Repo, body.Ref)
	if err != nil {
		controlError(rw, err)
		return
	}
	type outFile struct {
		Name       string `json:"name"`
		MediaType  string `json:"media_type"`
		Size       int    `json:"size"`
		DataBase64 string `json:"data_base64"`
	}
	resp := make([]outFile, 0, len(files))
	for _, f := range files {
		resp = append(resp, outFile{
			Name:       f.Name,
			MediaType:  f.MediaType,
			Size:       len(f.Data),
			DataBase64: base64.StdEncoding.EncodeToString(f.Data),
		})
	}
	writeJSON(rw, http.StatusOK, map[string]any{"files": resp})
}

// RegisterStorageReceive mounts the incremental `btrfs receive` handler when non-nil.
func RegisterStorageReceive(mux *http.ServeMux, receiveHandler http.Handler) {
	if receiveHandler != nil {
		mux.Handle("/v1/storage/receive", receiveHandler)
	}
}

func (a *clusterControlAPI) nfsStatus(rw http.ResponseWriter, r *http.Request) {
	mounts, err := a.svc.NFSStatus(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"mounts": mounts})
}

func (a *clusterControlAPI) nfsMount(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			problem(rw, http.StatusBadRequest, "invalid nfs mount payload", err.Error())
			return
		}
	}
	mounts, err := a.svc.MountNFS(r.Context(), body.Name)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"mounts": mounts})
}

func (a *clusterControlAPI) nfsUnmount(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		Lazy bool   `json:"lazy"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			problem(rw, http.StatusBadRequest, "invalid nfs unmount payload", err.Error())
			return
		}
	}
	if err := a.svc.UnmountNFS(r.Context(), body.Name, body.Lazy); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]string{"status": "unmounted"})
}

func controlError(rw http.ResponseWriter, err error) {
	var forbidden *domain.ForbiddenError
	switch {
	case errors.As(err, &forbidden):
		problem(rw, http.StatusForbidden, "forbidden", forbidden.Reason)
	case errors.Is(err, consensus.ErrConfigConflict):
		problem(rw, http.StatusConflict, "config changed", err.Error())
	case errors.Is(err, consensus.ErrNotLeader):
		problem(rw, http.StatusConflict, "not cluster leader", err.Error())
	case errors.Is(err, rootdomain.ErrValidation):
		problem(rw, http.StatusUnprocessableEntity, "validation error", err.Error())
	case errors.Is(err, domain.ErrAlreadyExists), errors.Is(err, rootdomain.ErrAlreadyExists):
		problem(rw, http.StatusConflict, "already exists", err.Error())
	case errors.Is(err, domain.ErrNotFound), errors.Is(err, rootdomain.ErrNotFound):
		problem(rw, http.StatusNotFound, "not found", err.Error())
	case errors.Is(err, rootdomain.ErrUnavailable):
		problem(rw, http.StatusServiceUnavailable, "service unavailable", err.Error())
	default:
		problem(rw, http.StatusInternalServerError, "cluster control call failed", err.Error())
	}
}
