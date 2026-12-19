package httpapi

import (
	"context"
	"io"
	"net/http"
	"path"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func registerArtifactRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/artifacts", OperationID: "list-job-artifacts",
		Summary: "List a build job's artifacts: name, bytes and sha256 of each, the commit, and whether the retention removed them (only with builds.serve_artifacts on; otherwise 403; 409 for a job that is not a build)"},
		func(ctx context.Context, in *struct {
			ID string `path:"id" maxLength:"48" doc:"Job id"`
		}) (*struct{ Body *service.ArtifactList }, error) {
			l, err := svc.Artifacts(ctx, in.ID)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.ArtifactList }{Body: l}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/artifacts/content", OperationID: "get-job-artifact",
		Summary: "Download one artifact of a build job by its name in the list, as bytes (application/octet-stream, as an attachment, never sniffed), with its sha256 in X-Artifact-SHA256 (only with builds.serve_artifacts on; otherwise 403). Only a name the job recorded is served"},
		func(ctx context.Context, in *struct {
			ID   string `path:"id" maxLength:"48" doc:"Job id"`
			Name string `query:"name" maxLength:"1024" required:"true" doc:"The artifact's name, as the list gives it"`
		}) (*huma.StreamResponse, error) {
			rc, art, err := svc.OpenArtifact(ctx, in.ID, in.Name)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &huma.StreamResponse{Body: func(hc huma.Context) {
				defer func() { _ = rc.Close() }()
				// A large artifact takes longer than the server's write timeout: lift it.
				if w, ok := hc.BodyWriter().(http.ResponseWriter); ok {
					_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
				}
				hc.SetHeader("Content-Type", "application/octet-stream")
				hc.SetHeader("X-Content-Type-Options", "nosniff")
				hc.SetHeader("Cache-Control", "no-store")
				hc.SetHeader("Content-Length", strconv.FormatInt(art.Bytes, 10))
				hc.SetHeader("Content-Disposition", "attachment; filename="+strconv.Quote(path.Base(art.Name)))
				hc.SetHeader("X-Artifact-SHA256", art.SHA256)
				_, _ = io.Copy(hc.BodyWriter(), rc)
			}}, nil
		})
}
