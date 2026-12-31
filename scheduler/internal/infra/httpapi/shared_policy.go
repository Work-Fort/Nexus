// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	policyv1 "github.com/Work-Fort/Proto/gen/go/workfort/policy/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// SharedPolicyPath is the base of the shared workfort.policy.v1 policy API.
const SharedPolicyPath = "/v1/policy/shared"

// SharedPolicyCapability is the capability /ui/health advertises for the shared policy API.
const SharedPolicyCapability = "workfort.policy.v1"

// registerSharedPolicy mounts the shared workfort.policy.v1 policy API on the same revision
// store and tier checks as /v1/admin/policy. Writes go to the Raft leader through write;
// rollback is super-admin only.
func registerSharedPolicy(mux *http.ServeMux, ap *adminPolicyAPI, guard, write func(http.HandlerFunc) http.Handler) {
	sp := &sharedPolicyAPI{svc: ap.svc}
	mux.Handle("GET "+SharedPolicyPath, guard(sp.get))
	mux.Handle("PUT "+SharedPolicyPath, write(sp.put))
	mux.Handle("POST "+SharedPolicyPath+"/validate", guard(sp.validate))
	mux.Handle("POST "+SharedPolicyPath+"/eval", guard(sp.eval))
	mux.Handle("GET "+SharedPolicyPath+"/capabilities", guard(sp.capabilities))
	mux.Handle("GET "+SharedPolicyPath+"/revisions", guard(sp.revisions))
	mux.Handle("GET "+SharedPolicyPath+"/revisions/{revision}", guard(sp.revision))
	mux.Handle("POST "+SharedPolicyPath+"/rollback", write(sp.rollback))
}

type sharedPolicyAPI struct{ svc *service.Service }

func writeProto(rw http.ResponseWriter, status int, m proto.Message) {
	b, err := wire.Marshal(m)
	if err != nil {
		problem(rw, http.StatusInternalServerError, "encode response", err.Error())
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_, _ = rw.Write(b)
}

func readProto(rw http.ResponseWriter, r *http.Request, m proto.Message) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, service.MaxPolicyBytes+1<<16))
	if err == nil && len(strings.TrimSpace(string(b))) > 0 {
		err = wire.Unmarshal(b, m)
	}
	if err != nil {
		problem(rw, http.StatusBadRequest, "invalid request", err.Error())
		return false
	}
	return true
}

func revisionToProto(rev domain.PolicyRevision) *policyv1.PolicyRevision {
	out := &policyv1.PolicyRevision{Revision: rev.Revision, Sha256: rev.SHA256, CreatedBy: rev.UpdatedBy, Note: rev.Comment}
	if !rev.CreatedAt.IsZero() {
		out.CreatedAt = timestamppb.New(rev.CreatedAt)
	}
	return out
}

// policyToProto maps a Nexus policy document onto the shared model: groups, and one rule per
// nexus rule (id "nexus[i]") with one grant per capability. Limits and scopes stay in the
// HuJSON document, which is the source of truth.
func policyToProto(raw string) *policyv1.Policy {
	doc, err := auth.DecodePolicyDocument([]byte(raw))
	if err != nil {
		return nil
	}
	out := &policyv1.Policy{}
	for _, name := range sortedKeys(doc.Groups) {
		out.Groups = append(out.Groups, &policyv1.Group{Name: name, Members: doc.Groups[name]})
	}
	for i, r := range doc.Nexus {
		rule := &policyv1.Rule{Id: "nexus[" + strconv.Itoa(i) + "]", Principals: r.Principals}
		for _, c := range r.Capabilities {
			rule.Grants = append(rule.Grants, &policyv1.Grant{Permission: c})
		}
		out.Rules = append(out.Rules, rule)
	}
	return out
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func snapshot(rev domain.PolicyRevision) *policyv1.PolicySnapshot {
	return &policyv1.PolicySnapshot{Revision: revisionToProto(rev), Policy: policyToProto(rev.RawPolicy), Hujson: rev.RawPolicy}
}

// draftRaw returns the HuJSON source of a draft, or a report refusing a structured draft:
// Nexus rules carry limits and scopes the structured model cannot express, so the HuJSON
// document stays the only write form.
func draftRaw(d *policyv1.PolicyDraft) (string, *policyv1.ValidationReport) {
	if d.GetPolicy() != nil {
		return "", invalidReport("structured_draft_unsupported", "draft.policy", "send the policy as draft.hujson: Nexus rules carry limits and scopes the structured form cannot express")
	}
	if strings.TrimSpace(d.GetHujson()) == "" {
		return "", invalidReport("empty_draft", "draft.hujson", "draft.hujson is empty")
	}
	return d.GetHujson(), nil
}

func invalidReport(code, path, msg string) *policyv1.ValidationReport {
	return &policyv1.ValidationReport{Issues: []*policyv1.ValidationIssue{{Severity: "error", Code: code, Path: path, Message: msg}}}
}

// invalidPolicyReport reports a draft the service refused: a failing assertion test is
// "assertion_failed" on draft.tests, anything else "invalid_policy".
func invalidPolicyReport(invalid *service.PolicyInvalidError) *policyv1.ValidationReport {
	if invalid.Code == "assertion_failed" {
		return invalidReport(invalid.Code, "draft.tests", invalid.Reason)
	}
	return invalidReport("invalid_policy", "draft", invalid.Reason)
}

func setRevisionHeaders(rw http.ResponseWriter, svc *service.Service, r *http.Request) {
	if rev, err := svc.ActivePolicy(r.Context()); err == nil {
		rw.Header().Set("ETag", strconv.Quote(strconv.FormatInt(rev.Revision, 10)))
	} else if errors.Is(err, domain.ErrNotFound) {
		rw.Header().Set("ETag", `"0"`)
	}
}

// ifMatch reads If-Match as a base revision when the body sets none.
func ifMatch(r *http.Request, base *int64) (*int64, error) {
	if base != nil {
		return base, nil
	}
	v := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
	if v == "" {
		return nil, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return nil, errors.New("If-Match must be a quoted non-negative revision")
	}
	return &n, nil
}

func (s *sharedPolicyAPI) get(rw http.ResponseWriter, r *http.Request) {
	c := adminFromContext(r.Context())
	rev, err := s.svc.ActivePolicy(r.Context())
	if errors.Is(err, domain.ErrNotFound) {
		rw.Header().Set("ETag", `"0"`)
		writeProto(rw, http.StatusOK, &policyv1.GetPolicyResponse{Snapshot: &policyv1.PolicySnapshot{Revision: &policyv1.PolicyRevision{}}, CanReplace: c.tier != auth.TierNone})
		return
	}
	if err != nil {
		policyError(rw, err)
		return
	}
	rw.Header().Set("ETag", strconv.Quote(strconv.FormatInt(rev.Revision, 10)))
	writeProto(rw, http.StatusOK, &policyv1.GetPolicyResponse{Snapshot: snapshot(rev), CanReplace: c.tier != auth.TierNone})
}

// sharedWrite runs a write and answers with the contract's status codes: 200 saved, 422 with
// a report when invalid, 409 on a stale base revision, 403 when the caller's tier may not
// make the change (the whole save is refused).
func (s *sharedPolicyAPI) sharedWrite(rw http.ResponseWriter, r *http.Request, w service.PolicyWrite, do func(service.PolicyWrite) (service.PolicySetResult, error)) (*policyv1.PolicyRevision, bool) {
	c := adminFromContext(r.Context())
	w.Tier, w.Actor, w.CallerNames = c.tier, c.actor, c.names
	res, err := do(w)
	var invalid *service.PolicyInvalidError
	switch {
	case err == nil:
		return revisionToProto(res.PolicyRevision), true
	case errors.As(err, &invalid):
		writeProto(rw, http.StatusUnprocessableEntity, &policyv1.ReplacePolicyResponse{Report: invalidPolicyReport(invalid)})
	case errors.Is(err, domain.ErrPolicyConflict):
		setRevisionHeaders(rw, s.svc, r)
		policyError(rw, err)
	default:
		policyError(rw, err)
	}
	return nil, false
}

func (s *sharedPolicyAPI) put(rw http.ResponseWriter, r *http.Request) {
	var req policyv1.ReplacePolicyRequest
	if !readProto(rw, r, &req) {
		return
	}
	raw, report := draftRaw(req.GetDraft())
	if report != nil {
		writeProto(rw, http.StatusUnprocessableEntity, &policyv1.ReplacePolicyResponse{Report: report})
		return
	}
	base, err := ifMatch(r, req.BaseRevision)
	if err != nil {
		problem(rw, http.StatusBadRequest, "invalid base revision", err.Error())
		return
	}
	w := service.PolicyWrite{RawPolicy: raw, Comment: req.GetNote(), ExpectedRevision: base}
	rev, ok := s.sharedWrite(rw, r, w, func(w service.PolicyWrite) (service.PolicySetResult, error) {
		return s.svc.SetPolicy(r.Context(), w)
	})
	if ok {
		rw.Header().Set("ETag", strconv.Quote(strconv.FormatInt(rev.GetRevision(), 10)))
		writeProto(rw, http.StatusOK, &policyv1.ReplacePolicyResponse{Saved: true, Revision: rev, Report: &policyv1.ValidationReport{Valid: true}})
	}
}

// validate runs the save's checks (parse, policy tests and the caller's tier boundary) as a
// dry run: always 200 for a well-formed request.
func (s *sharedPolicyAPI) validate(rw http.ResponseWriter, r *http.Request) {
	var req policyv1.ValidatePolicyRequest
	if !readProto(rw, r, &req) {
		return
	}
	raw, report := draftRaw(req.GetDraft())
	if report != nil {
		writeProto(rw, http.StatusOK, &policyv1.ValidatePolicyResponse{Report: report})
		return
	}
	c := adminFromContext(r.Context())
	_, err := s.svc.SetPolicy(r.Context(), service.PolicyWrite{RawPolicy: raw, DryRun: true, Tier: c.tier, Actor: c.actor, CallerNames: c.names})
	var invalid *service.PolicyInvalidError
	var forbidden *domain.ForbiddenError
	switch {
	case err == nil:
		report = &policyv1.ValidationReport{Valid: true}
	case errors.As(err, &invalid):
		report = invalidPolicyReport(invalid)
	case errors.As(err, &forbidden):
		report = invalidReport("forbidden_change", "draft", forbidden.Reason)
	default:
		policyError(rw, err)
		return
	}
	writeProto(rw, http.StatusOK, &policyv1.ValidatePolicyResponse{Report: report})
}

// eval answers whether a principal holds a permission under the active policy or a draft.
// With no permission it lists one decision per known capability.
func (s *sharedPolicyAPI) eval(rw http.ResponseWriter, r *http.Request) {
	var req policyv1.EvalPolicyRequest
	if !readProto(rw, r, &req) {
		return
	}
	if strings.TrimSpace(req.GetPrincipal()) == "" && strings.TrimSpace(req.GetPermission()) == "" {
		problem(rw, http.StatusBadRequest, "invalid eval request", "principal and permission are both empty")
		return
	}
	if strings.TrimSpace(req.GetPrincipal()) == "" {
		problem(rw, http.StatusBadRequest, "invalid eval request", "who-may queries are not supported yet: set principal")
		return
	}
	var raw string
	var revision *int64
	if d := req.GetDraft(); d != nil {
		var report *policyv1.ValidationReport
		if raw, report = draftRaw(d); report != nil {
			problem(rw, http.StatusBadRequest, "invalid draft", report.Issues[0].GetMessage())
			return
		}
	} else {
		rev, err := s.svc.ActivePolicy(r.Context())
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			policyError(rw, err)
			return
		}
		raw, revision = rev.RawPolicy, proto.Int64(rev.Revision)
	}
	var engine *auth.PolicyEngine
	if strings.TrimSpace(raw) != "" {
		e, err := auth.ParsePolicy([]byte(raw))
		if err != nil {
			problem(rw, http.StatusBadRequest, "invalid policy", err.Error())
			return
		}
		engine = e
	}
	who := strings.TrimSpace(req.GetPrincipal())
	p := auth.Principal{Subject: who, AuthMethod: "apikey"}
	if strings.Contains(who, "@") {
		p.Email = who
	}
	perms := []string{req.GetPermission()}
	if req.GetPermission() == "" {
		perms = auth.KnownCapabilities()[1:]
	}
	resp := &policyv1.EvalPolicyResponse{Permission: req.GetPermission(), Resource: req.GetResource(), Revision: revision}
	for _, perm := range perms {
		ok, reason := engine.CheckCapability(p, perm)
		d := &policyv1.EvalDecision{Principal: who, Allowed: ok, Permission: perm}
		if ok {
			d.Sources = []*policyv1.GrantSource{{Kind: "rule", Rule: reason, MatchedPrincipal: who, Grant: &policyv1.Grant{Permission: perm}}}
		} else {
			d.DeniedReason = reason
		}
		resp.Decisions = append(resp.Decisions, d)
	}
	writeProto(rw, http.StatusOK, resp)
}

var capabilityLabels = map[string]string{
	"*":                    "Everything",
	"policy:admin":         "Administer the policy (super-admin)",
	"policy:delegate":      "Delegated operations admin",
	"key:admin":            "Manage API keys",
	"admin:keys":           "Manage API keys (legacy alias)",
	"node:admin":           "Administer nodes",
	"node:operate":         "Run routine node operations",
	"vm:privileged":        "Run privileged VMs",
	"vm:nested-containers": "Run nested containers inside Kata VMs",
	"vm:launch":            "Launch VMs",
	"vm:exec":              "Run commands in VMs",
	"vm:delete":            "Delete VMs",
	"vm:logs":              "Read VM logs",
	"vm:read":              "View VMs",
	"vm:metrics":           "Read VM metrics",
	"vm:preview":           "Open VM preview endpoints",
	"build:submit":         "Submit builds",
	"build:profile":        "Define build profiles",
	"drive:create":         "Create drives",
	"drive:snapshot-admin": "Administer drive snapshots",
	"host-share:attach":    "Attach host shares",
	"image:import":         "Import images",
	"device:use":           "Use host devices for another identity",
	"device:attach":        "Attach host devices to VMs",
}

func (s *sharedPolicyAPI) capabilities(rw http.ResponseWriter, _ *http.Request) {
	resp := &policyv1.ListCapabilitiesResponse{Service: "nexus", BundlesSupported: proto.Bool(false)}
	for _, c := range auth.KnownCapabilities() {
		label := capabilityLabels[c]
		if label == "" {
			label = c
		}
		cp := &policyv1.Capability{Name: c, Label: label, Privileged: auth.IsProtectedCapability(c)}
		if c == "key:admin" {
			cp.Aliases = []string{"admin:keys"}
		}
		resp.Capabilities = append(resp.Capabilities, cp)
	}
	writeProto(rw, http.StatusOK, resp)
}

func (s *sharedPolicyAPI) revisions(rw http.ResponseWriter, r *http.Request) {
	revs, err := s.svc.PolicyRevisions(r.Context())
	if err != nil {
		policyError(rw, err)
		return
	}
	before, err := queryRevision(r, "before")
	if err != nil {
		problem(rw, http.StatusBadRequest, "invalid before", err.Error())
		return
	}
	limit := 50
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	resp := &policyv1.ListPolicyRevisionsResponse{}
	for _, rev := range revs {
		if before != nil && rev.Revision >= *before {
			continue
		}
		if len(resp.Revisions) == limit {
			resp.NextBefore = proto.Int64(resp.Revisions[len(resp.Revisions)-1].GetRevision())
			break
		}
		resp.Revisions = append(resp.Revisions, revisionToProto(rev))
	}
	writeProto(rw, http.StatusOK, resp)
}

func (s *sharedPolicyAPI) revision(rw http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.PathValue("revision"), 10, 64)
	if err != nil || n <= 0 {
		problem(rw, http.StatusBadRequest, "invalid revision", "revision must be a positive integer")
		return
	}
	rev, err := s.svc.PolicyRevision(r.Context(), n)
	if err != nil {
		policyError(rw, err)
		return
	}
	writeProto(rw, http.StatusOK, &policyv1.GetPolicyRevisionResponse{Snapshot: snapshot(rev)})
}

// rollback re-stores an earlier revision as a new one; super-admins only.
func (s *sharedPolicyAPI) rollback(rw http.ResponseWriter, r *http.Request) {
	if adminFromContext(r.Context()).tier != auth.TierSuper {
		problem(rw, http.StatusForbidden, "forbidden", "rolling the policy back is reserved for super-admins")
		return
	}
	var req policyv1.RollbackPolicyRequest
	if !readProto(rw, r, &req) {
		return
	}
	if req.GetRevision() <= 0 {
		problem(rw, http.StatusBadRequest, "invalid revision", "revision must be a positive integer")
		return
	}
	base, err := ifMatch(r, req.BaseRevision)
	if err != nil {
		problem(rw, http.StatusBadRequest, "invalid base revision", err.Error())
		return
	}
	w := service.PolicyWrite{Comment: req.GetNote(), ExpectedRevision: base}
	rev, ok := s.sharedWrite(rw, r, w, func(w service.PolicyWrite) (service.PolicySetResult, error) {
		return s.svc.RollbackPolicy(r.Context(), req.GetRevision(), w)
	})
	if ok {
		rev.RolledBackFrom = proto.Int64(req.GetRevision())
		writeProto(rw, http.StatusOK, &policyv1.RollbackPolicyResponse{Saved: true, Revision: rev, Report: &policyv1.ValidationReport{Valid: true}})
	}
}
