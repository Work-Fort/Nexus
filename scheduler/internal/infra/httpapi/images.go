// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterImages mounts Nexus-managed container image pull, peer sync, and archive
// streaming endpoints onto mux.
func RegisterImages(mux *http.ServeMux, svc *service.Service) {
	im := &imageAPI{svc: svc}
	mux.HandleFunc("GET /v1/images", im.list)
	mux.HandleFunc("POST /v1/images/pull", im.pull)
	mux.HandleFunc("POST /v1/images/sync", im.sync)
	mux.HandleFunc("GET /v1/images/export", im.exportArchive)
	mux.HandleFunc("POST /v1/images/import", im.importArchive)
	mux.HandleFunc("GET /v1/images/tasks", im.listTasks)
	mux.HandleFunc("GET /v1/images/tasks/{id}", im.getTask)
}

type imageAPI struct{ svc *service.Service }

func (a *imageAPI) list(rw http.ResponseWriter, r *http.Request) {
	imgs, err := a.svc.ListImages(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"images": imgs})
}

func (a *imageAPI) pull(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Ref   string `json:"ref"`
		Async bool   `json:"async"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid image pull payload", err.Error())
		return
	}
	if body.Async {
		task, err := a.svc.StartPullImage(r.Context(), body.Ref)
		if err != nil {
			controlError(rw, err)
			return
		}
		writeJSON(rw, http.StatusAccepted, task)
		return
	}
	rc := http.NewResponseController(rw)
	_ = rc.SetWriteDeadline(time.Time{})
	res, err := a.svc.PullImage(r.Context(), body.Ref)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

func (a *imageAPI) sync(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Ref   string `json:"ref"`
		Peer  string `json:"peer"`
		Link  string `json:"link"`
		Async bool   `json:"async"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid image sync payload", err.Error())
		return
	}
	if body.Async {
		task, err := a.svc.StartSyncImageFromPeer(r.Context(), body.Peer, body.Ref, body.Link)
		if err != nil {
			controlError(rw, err)
			return
		}
		writeJSON(rw, http.StatusAccepted, task)
		return
	}
	rc := http.NewResponseController(rw)
	_ = rc.SetWriteDeadline(time.Time{})
	res, err := a.svc.SyncImageFromPeer(r.Context(), body.Peer, body.Ref, body.Link)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

type tarStreamWriter struct {
	rw      http.ResponseWriter
	started bool
}

func (w *tarStreamWriter) Write(p []byte) (int, error) {
	if !w.started {
		w.rw.Header().Set("Content-Type", "application/x-tar")
		w.rw.WriteHeader(http.StatusOK)
		w.started = true
	}
	return w.rw.Write(p)
}

func (a *imageAPI) exportArchive(rw http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(rw)
	_ = rc.SetWriteDeadline(time.Time{})
	ref := r.URL.Query().Get("ref")
	sw := &tarStreamWriter{rw: rw}
	if err := a.svc.ExportImage(r.Context(), ref, sw); err != nil {
		if !sw.started {
			controlError(rw, err)
		}
		return
	}
	if !sw.started {
		rw.Header().Set("Content-Type", "application/x-tar")
		rw.WriteHeader(http.StatusOK)
	}
}

func (a *imageAPI) importArchive(rw http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(rw)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	res, err := a.svc.ImportImage(r.Context(), r.Body)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

func (a *imageAPI) listTasks(rw http.ResponseWriter, _ *http.Request) {
	writeJSON(rw, http.StatusOK, map[string]any{"tasks": a.svc.ListImageTasks()})
}

func (a *imageAPI) getTask(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, ok := a.svc.GetImageTask(id)
	if !ok {
		problem(rw, http.StatusNotFound, "image task not found", id)
		return
	}
	writeJSON(rw, http.StatusOK, task)
}
