package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"nexus/internal/service"
)

type usageIntervalsInput struct {
	From    string `query:"from" doc:"Start of the range: a date (midnight in the configured zone) or an RFC 3339 time. Empty: the beginning"`
	To      string `query:"to" doc:"End of the range: a date (that whole day is included) or an RFC 3339 time (exclusive). Empty: now and later"`
	Machine string `query:"machine" doc:"Only this machine's rows"`
	Lane    string `query:"lane" enum:"main,background," doc:"Only this lane"`
	Slot    int    `query:"slot" default:"-1" minimum:"-1" maximum:"8" doc:"Only this background slot (1 to limits.background_slots; the main lane is slot 0); -1: any"`
	Format  string `query:"format" enum:"json,csv" default:"json"`
	Limit   int    `query:"limit" default:"0" minimum:"0" maximum:"1000000" doc:"At most this many rows (0: all); next_offset says where the next page starts"`
	Offset  int    `query:"offset" default:"0" minimum:"0"`
}

type usageRawOutput struct {
	ContentType        string `header:"Content-Type"`
	ContentDisposition string `header:"Content-Disposition"`
	Body               []byte
}

func registerUsageRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/usage/intervals", OperationID: "get-usage-intervals",
		Summary: "The occupancy ledger as it was recorded: one row per interval of a lane (the main lane, and each background slot) with its kind, job, owner, step, tool, job kind, server, start and end (UTC and the configured zone), length, source (live, recovered or backfill) and whether it is approximate. Rows overlapping the range are returned whole, not clipped. format=csv gives the same rows as CSV, with a header line"},
		func(ctx context.Context, in *usageIntervalsInput) (*usageRawOutput, error) {
			q := service.UsageQuery{From: in.From, To: in.To, Machine: in.Machine, Lane: in.Lane, Limit: in.Limit, Offset: in.Offset}
			if in.Slot >= 0 {
				q.Slot = &in.Slot
			}
			ex, err := svc.UsageIntervals(ctx, q)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			if in.Format == "csv" {
				var sb strings.Builder
				if err := service.WriteUsageCSV(&sb, ex.Intervals); err != nil {
					return nil, mapDomainErr(err)
				}
				return &usageRawOutput{ContentType: "text/csv; charset=utf-8", ContentDisposition: `attachment; filename="usage-intervals.csv"`, Body: []byte(sb.String())}, nil
			}
			b, err := json.Marshal(ex)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &usageRawOutput{ContentType: "application/json", Body: b}, nil
		})
}
