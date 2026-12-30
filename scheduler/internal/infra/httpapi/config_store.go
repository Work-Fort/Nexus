// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"io"
	"net/http"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterConfigStore mounts SQLite-backed dynamic configuration CRUD routes onto mux.
func RegisterConfigStore(mux *http.ServeMux, svc *service.Service) {
	ca := &configStoreAPI{svc: svc}
	mux.HandleFunc("GET /v1/config", ca.getAll)
	mux.HandleFunc("POST /v1/config/import", ca.importAll)

	mux.HandleFunc("GET /v1/config/tools", ca.listTools)
	mux.HandleFunc("PUT /v1/config/tools/{name}", ca.putTool)
	mux.HandleFunc("DELETE /v1/config/tools/{name}", ca.deleteTool)

	mux.HandleFunc("GET /v1/config/engines", ca.listEngines)
	mux.HandleFunc("PUT /v1/config/engines/{name}", ca.putEngine)
	mux.HandleFunc("DELETE /v1/config/engines/{name}", ca.deleteEngine)

	mux.HandleFunc("GET /v1/config/cluster-links", ca.getSectionHandler(domain.ConfigSectionClusterLinks, json.RawMessage("[]")))
	mux.HandleFunc("PUT /v1/config/cluster-links", ca.putSectionHandler(domain.ConfigSectionClusterLinks))

	mux.HandleFunc("GET /v1/config/baseline", ca.getSectionHandler(domain.ConfigSectionBaseline, json.RawMessage("{}")))
	mux.HandleFunc("PUT /v1/config/baseline", ca.putSectionHandler(domain.ConfigSectionBaseline))

	mux.HandleFunc("GET /v1/config/gpu-clocks", ca.getSectionHandler(domain.ConfigSectionGPUClocks, json.RawMessage(`{"driver":"none"}`)))
	mux.HandleFunc("PUT /v1/config/gpu-clocks", ca.putSectionHandler(domain.ConfigSectionGPUClocks))

	mux.HandleFunc("GET /v1/config/cluster", ca.getSectionHandler(domain.ConfigSectionCluster, json.RawMessage("{}")))
	mux.HandleFunc("PUT /v1/config/cluster", ca.putSectionHandler(domain.ConfigSectionCluster))

	mux.HandleFunc("GET /v1/config/peers", ca.getSectionHandler(domain.ConfigSectionPeers, json.RawMessage("{}")))
	mux.HandleFunc("PUT /v1/config/peers", ca.putSectionHandler(domain.ConfigSectionPeers))

	mux.HandleFunc("GET /v1/config/listen", ca.getSectionHandler(domain.ConfigSectionListen, json.RawMessage("[]")))
	mux.HandleFunc("PUT /v1/config/listen", ca.putSectionHandler(domain.ConfigSectionListen))

	mux.HandleFunc("GET /v1/config/builds", ca.getSectionHandler(domain.ConfigSectionBuilds, json.RawMessage("{}")))
	mux.HandleFunc("PUT /v1/config/builds", ca.putSectionHandler(domain.ConfigSectionBuilds))
	// Per-profile routes: build:profile or node:admin (the auth middleware); the service refuses
	// build:profile what only node:admin may set. Changes apply at once, without a restart.
	mux.HandleFunc("GET /v1/config/builds/profiles", ca.listBuildProfiles)
	mux.HandleFunc("GET /v1/config/builds/profiles/{name}", ca.getBuildProfile)
	mux.HandleFunc("PUT /v1/config/builds/profiles/{name}", ca.putBuildProfile)
	mux.HandleFunc("DELETE /v1/config/builds/profiles/{name}", ca.deleteBuildProfile)

	mux.HandleFunc("GET /v1/config/memory", ca.getSectionHandler(domain.ConfigSectionMemory, json.RawMessage("{}")))
	mux.HandleFunc("PUT /v1/config/memory", ca.putSectionHandler(domain.ConfigSectionMemory))

	mux.HandleFunc("GET /v1/config/cloud_pools", ca.getSectionHandler(domain.ConfigSectionCloudPools, json.RawMessage("{}")))
	mux.HandleFunc("PUT /v1/config/cloud_pools", ca.putSectionHandler(domain.ConfigSectionCloudPools))

	mux.HandleFunc("GET /v1/config/exec", ca.getSectionHandler(domain.ConfigSectionExec, defaultExecLimits()))
	mux.HandleFunc("PUT /v1/config/exec", ca.putSectionHandler(domain.ConfigSectionExec))
}

// defaultExecLimits is the exec section reported while none is set.
func defaultExecLimits() json.RawMessage {
	b, _ := json.Marshal(rootdomain.DefaultExecLimits()) // three integers: cannot fail
	return b
}

type configStoreAPI struct{ svc *service.Service }

func (a *configStoreAPI) getAll(rw http.ResponseWriter, r *http.Request) {
	snap, err := a.svc.GetDBConfig(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, snap)
}

func (a *configStoreAPI) importAll(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Tools        map[string]json.RawMessage `json:"tools"`
		Engines      map[string]json.RawMessage `json:"engines"`
		ClusterLinks json.RawMessage            `json:"cluster_links"`
		Baseline     json.RawMessage            `json:"baseline"`
		GPUClocks    json.RawMessage            `json:"gpu_clocks"`
		Cluster      json.RawMessage            `json:"cluster"`
		Peers        json.RawMessage            `json:"peers"`
		Listen       json.RawMessage            `json:"listen"`
		Builds       json.RawMessage            `json:"builds"`
		Memory       json.RawMessage            `json:"memory"`
		CloudPools   json.RawMessage            `json:"cloud_pools"`
		Exec         json.RawMessage            `json:"exec"`
		Overwrite    bool                       `json:"overwrite"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid config import payload", err.Error())
		return
	}
	snap, err := a.svc.ImportDBConfig(r.Context(), domain.DBConfigSnapshot{
		Tools:        body.Tools,
		Engines:      body.Engines,
		ClusterLinks: body.ClusterLinks,
		Baseline:     body.Baseline,
		GPUClocks:    body.GPUClocks,
		Cluster:      body.Cluster,
		Peers:        body.Peers,
		Listen:       body.Listen,
		Builds:       body.Builds,
		Memory:       body.Memory,
		CloudPools:   body.CloudPools,
		Exec:         body.Exec,
	}, body.Overwrite)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"config": snap, "restart_required": true})
}

func (a *configStoreAPI) listTools(rw http.ResponseWriter, r *http.Request) {
	tools, err := a.svc.ListConfigTools(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"tools": tools})
}

func (a *configStoreAPI) putTool(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		problem(rw, http.StatusBadRequest, "read tool payload", err.Error())
		return
	}
	if err := a.svc.PutConfigTool(r.Context(), name, json.RawMessage(raw)); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"name": name, "restart_required": true})
}

func (a *configStoreAPI) deleteTool(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := a.svc.DeleteConfigTool(r.Context(), name); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"deleted": name, "restart_required": true})
}

func (a *configStoreAPI) listEngines(rw http.ResponseWriter, r *http.Request) {
	engines, err := a.svc.ListConfigEngines(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"engines": engines})
}

func (a *configStoreAPI) putEngine(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		problem(rw, http.StatusBadRequest, "read engine payload", err.Error())
		return
	}
	if err := a.svc.PutConfigEngine(r.Context(), name, json.RawMessage(raw)); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"name": name, "restart_required": true})
}

func (a *configStoreAPI) deleteEngine(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := a.svc.DeleteConfigEngine(r.Context(), name); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"deleted": name, "restart_required": true})
}

func (a *configStoreAPI) getSectionHandler(section string, fallback json.RawMessage) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		raw, ok, err := a.svc.GetConfigSection(r.Context(), section)
		if err != nil {
			controlError(rw, err)
			return
		}
		if !ok {
			raw = fallback
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write(raw)
	}
}

func (a *configStoreAPI) putSectionHandler(section string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			problem(rw, http.StatusBadRequest, "read section payload", err.Error())
			return
		}
		if err := a.svc.PutConfigSection(r.Context(), section, json.RawMessage(raw)); err != nil {
			controlError(rw, err)
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"section": section,
			"restart_required": section != domain.ConfigSectionExec})
	}
}

func (a *configStoreAPI) listBuildProfiles(rw http.ResponseWriter, r *http.Request) {
	profiles, err := a.svc.ListBuildProfiles(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"profiles": profiles})
}

func (a *configStoreAPI) getBuildProfile(rw http.ResponseWriter, r *http.Request) {
	p, err := a.svc.GetBuildProfile(r.Context(), r.PathValue("name"))
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, p)
}

func (a *configStoreAPI) putBuildProfile(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		problem(rw, http.StatusBadRequest, "read build profile payload", err.Error())
		return
	}
	if err := a.svc.PutBuildProfile(r.Context(), name, json.RawMessage(raw)); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"name": name, "restart_required": false})
}

func (a *configStoreAPI) deleteBuildProfile(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := a.svc.DeleteBuildProfile(r.Context(), name); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"deleted": name, "restart_required": false})
}
