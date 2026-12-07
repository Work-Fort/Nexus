package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// outputWindow is how long one write to a follower may take before the connection is given up.
const outputWindow = 30 * time.Second

type stepLogInput struct {
	ID     string `path:"id" maxLength:"48" doc:"Job id"`
	Step   string `path:"step" maxLength:"96" doc:"A step's name, its number from 1, or last (the running step, else the latest one)"`
	Follow bool   `query:"follow" doc:"Keep the answer open and send what the log gets, as chunked text, until the step ends and the log is read to its end, the log is idle for outputs.follow_idle_seconds, or the client leaves"`
	Tail   int    `query:"tail" minimum:"0" maximum:"1000000" doc:"The last N lines (cut to outputs.max_tail_lines). 0: not a tail"`
	Offset int64  `query:"offset" minimum:"0" doc:"Start at this byte (ignored with tail)"`
	Bytes  int64  `query:"bytes" minimum:"0" doc:"At most this many bytes (cut to outputs.max_read_bytes). 0: the cap"`
	Raw    bool   `query:"raw" doc:"Send a file that is not text too (as application/octet-stream)"`
}

type filesInput struct {
	ID   string `path:"id" maxLength:"48" doc:"Job id"`
	Path string `query:"path" maxLength:"1024" doc:"A path inside the job's results directory; empty: the directory itself"`
}

type fileContentInput struct {
	ID         string `path:"id" maxLength:"48" doc:"Job id"`
	Path       string `query:"path" maxLength:"1024" required:"true" doc:"A file inside the job's results directory"`
	Decompress bool   `query:"decompress" doc:"Read a .zst file decompressed; the caps apply to the decompressed bytes"`
	Tail       int    `query:"tail" minimum:"0" maximum:"1000000" doc:"The last N lines (cut to outputs.max_tail_lines). 0: not a tail"`
	Offset     int64  `query:"offset" minimum:"0" doc:"Start at this byte (ignored with tail)"`
	Bytes      int64  `query:"bytes" minimum:"0" doc:"At most this many bytes (cut to outputs.max_read_bytes). 0: the cap"`
	Raw        bool   `query:"raw" doc:"Send a file that is not text too (as application/octet-stream)"`
}

// contentType is text unless the caller asked for raw bytes of something that is not.
func outputType(data []byte, raw bool) string {
	if raw && !looksText(data) {
		return "application/octet-stream"
	}
	return "text/plain; charset=utf-8"
}

func looksText(b []byte) bool {
	for _, c := range b[:min(len(b), 8192)] {
		if c == 0 {
			return false
		}
	}
	return true
}

// textResponse sends a read as text with its position in headers. The type is text/plain or
// octet-stream and sniffing is off, so a file of the tools is never run as a page.
func textResponse(res domain.OutputRead, raw bool) *huma.StreamResponse {
	return &huma.StreamResponse{Body: func(ctx huma.Context) {
		ctx.SetHeader("Content-Type", outputType(res.Data, raw))
		ctx.SetHeader("X-Content-Type-Options", "nosniff")
		ctx.SetHeader("Cache-Control", "no-store")
		ctx.SetHeader("X-Output-Size", strconv.FormatInt(res.Size, 10))
		ctx.SetHeader("X-Output-Offset", strconv.FormatInt(res.Offset, 10))
		ctx.SetHeader("X-Output-Next", strconv.FormatInt(res.Next, 10))
		ctx.SetHeader("X-Output-Truncated", strconv.FormatBool(res.Truncated))
		_, _ = ctx.BodyWriter().Write(res.Data)
	}}
}

func registerOutputRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/engine-log", OperationID: "get-engine-log",
		Summary: "The last lines of the engine's journal while the job's engine runs (only with outputs.serve on; otherwise 403; 409 when the job's engine is not running). Plain text; tail is cut to outputs.max_tail_lines (default 200)"},
		func(ctx context.Context, in *struct {
			ID   string `path:"id" maxLength:"48" doc:"Job id"`
			Tail int    `query:"tail" minimum:"0" maximum:"1000000" doc:"The last N lines (default 200)"`
		}) (*huma.StreamResponse, error) {
			res, err := svc.EngineLog(ctx, in.ID, in.Tail)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return textResponse(domain.OutputRead{Data: []byte(res.Text), Size: int64(len(res.Text)), Next: int64(len(res.Text)), Truncated: res.Truncated}, false), nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/steps/{step}/log", OperationID: "get-step-log",
		Summary: "Read a step's log (only with outputs.serve on; otherwise 403). The whole log up to the byte cap, or tail=N lines, or from an offset; the headers X-Output-Size, -Offset, -Next and -Truncated say where the answer lies, so a client can read on from Next. follow=1 keeps the answer open and sends what the log gets"},
		func(ctx context.Context, in *stepLogInput) (*huma.StreamResponse, error) {
			if in.Follow {
				f, err := svc.FollowStepLog(ctx, in.ID, in.Step, in.Tail)
				if err != nil {
					return nil, mapDomainErr(err)
				}
				return followResponse(f), nil
			}
			res, err := svc.StepLog(ctx, in.ID, in.Step, service.OutputRequest{Tail: in.Tail, Offset: in.Offset, Bytes: in.Bytes, Raw: in.Raw})
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return textResponse(res, in.Raw), nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/files", OperationID: "list-job-files",
		Summary: "List a directory of a job's results directory, or say what a file is (only with outputs.serve on; otherwise 403). Symbolic links are listed as links and cannot be followed"},
		func(ctx context.Context, in *filesInput) (*struct{ Body *service.OutputListing }, error) {
			l, err := svc.JobFiles(ctx, in.ID, in.Path)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.OutputListing }{Body: l}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/files/content", OperationID: "get-job-file",
		Summary: "Read a file of a job's results directory (only with outputs.serve on; otherwise 403), capped like a log. A file that is not text is refused with 415 unless raw=1; a .zst file can be read decompressed with decompress=1"},
		func(ctx context.Context, in *fileContentInput) (*huma.StreamResponse, error) {
			req := service.OutputRequest{Tail: in.Tail, Offset: in.Offset, Bytes: in.Bytes, Raw: in.Raw}
			req.Decompress = in.Decompress
			res, err := svc.JobFile(ctx, in.ID, in.Path, req)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return textResponse(res, in.Raw), nil
		})
}

// followResponse streams a follower's log as chunked text. The write deadline is moved on
// with every write, so the server's overall limit does not end a follow that is alive.
func followResponse(f *service.Follower) *huma.StreamResponse {
	return &huma.StreamResponse{Body: func(hc huma.Context) {
		defer f.Close()
		w, _ := hc.BodyWriter().(http.ResponseWriter)
		rc := http.NewResponseController(w)
		hc.SetHeader("Content-Type", "text/plain; charset=utf-8")
		hc.SetHeader("X-Content-Type-Options", "nosniff")
		hc.SetHeader("Cache-Control", "no-store")
		hc.SetHeader("X-Accel-Buffering", "no")
		send := func(b []byte) error {
			_ = rc.SetWriteDeadline(time.Now().Add(outputWindow))
			if _, err := hc.BodyWriter().Write(b); err != nil {
				return err
			}
			return rc.Flush()
		}
		if err := send(f.Initial); err != nil {
			return
		}
		_ = f.Run(hc.Context(), send)
	}}
}
