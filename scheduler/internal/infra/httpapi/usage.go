package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/service"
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

type usageSummaryInput struct {
	From    string `query:"from" doc:"First day: a date (midnight in the configured zone) or an RFC 3339 time. Empty with to: the last seven days up to today"`
	To      string `query:"to" doc:"Last day: a date (that whole day is included) or an RFC 3339 time (exclusive)"`
	Machine string `query:"machine" doc:"Only this machine"`
	Format  string `query:"format" enum:"json,csv" default:"json"`
}

func registerUsageRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/usage/backfill", OperationID: "post-usage-backfill",
		Summary: "Rebuild the ledger's history from the job records: the rows of source backfill are replaced (every one is approximate), rows of any other source are never changed, each lane is filled only up to its first live row, and the result is checked to tile before it is kept (an error leaves the ledger as it was). It is safe to run again. The daemon runs it once by itself the first time it starts with a ledger. Returns what it wrote, by lane"},
		func(ctx context.Context, _ *struct{}) (*usageRawOutput, error) {
			rep, err := svc.UsageBackfill(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			b, err := json.Marshal(rep)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &usageRawOutput{ContentType: "application/json", Body: b}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/usage", OperationID: "get-usage",
		Summary: "The machine-hours report of a range: per day and per week and lane the busy, idle (by reason) and down seconds, the time no interval covers (unrecorded), the part of each resting on approximate intervals, and two utilization figures (busy over wall-clock time, down time included; and busy over busy plus idle); the machine's energy per period from its counter readings; busy time by owner and by job kind (job-less install, restore and state-change time is the kind and owner \"overhead\"). Days are cut at midnight in the configured zone. format=csv gives one flat table"},
		func(ctx context.Context, in *usageSummaryInput) (*usageRawOutput, error) {
			sum, err := svc.UsageSummary(ctx, service.UsageSummaryQuery{From: in.From, To: in.To, Machine: in.Machine})
			if err != nil {
				return nil, mapDomainErr(err)
			}
			if in.Format == "csv" {
				var sb strings.Builder
				if err := service.WriteUsageSummaryCSV(&sb, sum); err != nil {
					return nil, mapDomainErr(err)
				}
				return &usageRawOutput{ContentType: "text/csv; charset=utf-8", ContentDisposition: `attachment; filename="usage.csv"`, Body: []byte(sb.String())}, nil
			}
			b, err := json.Marshal(sum)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &usageRawOutput{ContentType: "application/json", Body: b}, nil
		})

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
