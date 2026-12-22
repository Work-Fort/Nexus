// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/Work-Fort/Nexus/internal/app"
)

type importVMInput struct {
	StrictDevices bool   `query:"strict_devices" default:"false" doc:"Error on missing devices"`
	Start         bool   `query:"start" default:"false" doc:"Start the VM immediately after import; if the start fails, the imported VM is removed again"`
	RawBody       []byte `contentType:"application/zstd"`
}

type importVMOutput struct {
	Body importVMBody
}

type importVMBody struct {
	VM       vmResponse `json:"vm"`
	Warnings []string   `json:"warnings,omitempty"`
}

// liftDeadlines lets a request outlive the server's read and write timeouts.
func liftDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
}

// withoutDeadlinesMiddleware is huma middleware that lifts the server's read
// and write timeouts from an operation that may run for a long time.
func withoutDeadlinesMiddleware(ctx huma.Context, next func(huma.Context)) {
	_, w := humago.Unwrap(ctx)
	liftDeadlines(w)
	next(ctx)
}

// streamImport is huma middleware that serves the import operation itself,
// reading the archive straight from the request body; huma would otherwise
// read the whole body into memory first.
func streamImport(svc *app.VMService) func(huma.Context, func(huma.Context)) {
	return func(hctx huma.Context, _ func(huma.Context)) {
		r, w := humago.Unwrap(hctx)
		liftDeadlines(w)
		q := r.URL.Query()
		strict, err := queryBool(q.Get("strict_devices"))
		if err != nil {
			writeStatusError(w, huma.Error422UnprocessableEntity("strict_devices: "+err.Error()))
			return
		}
		start, err := queryBool(q.Get("start"))
		if err != nil {
			writeStatusError(w, huma.Error422UnprocessableEntity("start: "+err.Error()))
			return
		}
		body := r.Body
		if limit := svc.ImportMaxBytes(); limit > 0 {
			if r.ContentLength > limit {
				writeStatusError(w, huma.NewError(http.StatusRequestEntityTooLarge,
					fmt.Sprintf("archive of %d bytes is larger than the import limit of %d bytes", r.ContentLength, limit)))
				return
			}
			body = http.MaxBytesReader(w, r.Body, limit)
		}
		result, err := svc.ImportAndStartVM(r.Context(), body, strict, start)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeStatusError(w, huma.NewError(http.StatusRequestEntityTooLarge,
					fmt.Sprintf("archive is larger than the import limit of %d bytes", tooLarge.Limit)))
				return
			}
			writeStatusError(w, mapDomainError(err))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importVMBody{VM: vmToResponse(svc, result.VM), Warnings: result.Warnings})
	}
}

func queryBool(v string) (bool, error) {
	if v == "" {
		return false, nil
	}
	return strconv.ParseBool(v)
}

// writeStatusError writes err, an error from mapDomainError or huma.NewError,
// as a problem document.
func writeStatusError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	var se huma.StatusError
	if errors.As(err, &se) {
		status = se.GetStatus()
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(err)
}

// lazyArchiveWriter sends the export's response headers with the first byte
// of the archive, so an error found before then still gets its own status.
type lazyArchiveWriter struct {
	w       http.ResponseWriter
	started bool
}

func (l *lazyArchiveWriter) begin() {
	l.started = true
	l.w.Header().Set("Content-Type", "application/zstd")
	l.w.Header().Set("Content-Disposition", `attachment; filename="nexus-backup.tar.zst"`)
	l.w.WriteHeader(http.StatusOK)
}

func (l *lazyArchiveWriter) Write(p []byte) (int, error) {
	if !l.started {
		l.begin()
	}
	return l.w.Write(p)
}
