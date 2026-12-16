// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterBundles mounts remote tool/script/input bundle staging endpoints onto mux.
func RegisterBundles(mux *http.ServeMux, svc *service.Service) {
	ba := &bundlesAPI{svc: svc}
	mux.HandleFunc("GET /v1/bundles", ba.list)
	mux.HandleFunc("GET /v1/bundles/{name}", ba.get)
	mux.HandleFunc("PUT /v1/bundles/{name}", ba.put)
	mux.HandleFunc("DELETE /v1/bundles/{name}", ba.del)
	mux.HandleFunc("POST /v1/bundles/{name}/sync", ba.sync)
}

type bundlesAPI struct{ svc *service.Service }

func (a *bundlesAPI) list(rw http.ResponseWriter, _ *http.Request) {
	list, err := a.svc.ListBundles()
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"bundles": list})
}

func (a *bundlesAPI) get(rw http.ResponseWriter, r *http.Request) {
	info, err := a.svc.GetBundle(r.PathValue("name"))
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, info)
}

func (a *bundlesAPI) put(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	extract := r.URL.Query().Get("extract") == "true" ||
		strings.Contains(ct, "gzip") ||
		strings.Contains(ct, "x-tar") ||
		strings.Contains(ct, "application/tar")
	if extract {
		info, err := a.svc.PutBundleArchive(r.Context(), name, r.Body)
		if err != nil {
			controlError(rw, err)
			return
		}
		writeJSON(rw, http.StatusOK, info)
		return
	}

	rel := r.URL.Query().Get("filename")
	var mode os.FileMode
	if rawMode := strings.TrimSpace(r.URL.Query().Get("chmod")); rawMode != "" {
		parsed, err := strconv.ParseUint(rawMode, 8, 32)
		if err != nil {
			problem(rw, http.StatusBadRequest, "invalid chmod mode", err.Error())
			return
		}
		mode = os.FileMode(parsed)
	}
	info, err := a.svc.PutBundleFile(r.Context(), name, rel, mode, r.Body)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, info)
}

func (a *bundlesAPI) del(rw http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteBundle(r.Context(), r.PathValue("name")); err != nil {
		controlError(rw, err)
		return
	}
	rw.WriteHeader(http.StatusNoContent)
}

func (a *bundlesAPI) sync(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Peers []string `json:"peers"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && err != io.EOF {
			problem(rw, http.StatusBadRequest, "invalid bundle sync payload", err.Error())
			return
		}
	}
	results, err := a.svc.SyncBundle(r.Context(), r.PathValue("name"), body.Peers)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"results": results})
}
