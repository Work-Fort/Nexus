package domain

// DelegatedActingKind is the kind of principal a delegated read is for.
type DelegatedActingKind int

// The acting kinds of workfort.common.v1.ActingPrincipalKind (0 and other numbers: refused).
const (
	ActingUnspecified DelegatedActingKind = 0
	ActingHuman       DelegatedActingKind = 1
	ActingAgent       DelegatedActingKind = 2
)

// DelegatedOperation is what a delegated read reads (workfort.nexus.v1.DelegatedJobReadOperation).
type DelegatedOperation int

// The operations; 0 and other numbers are refused.
const (
	DelegatedOpUnspecified DelegatedOperation = 0
	DelegatedOpReadJob     DelegatedOperation = 1
	DelegatedOpReadLog     DelegatedOperation = 2
	DelegatedOpArtifact    DelegatedOperation = 3
)

// HiveAgentsIssuer is the fixed issuer of Hive agents in a delegation context.
const HiveAgentsIssuer = "urn:workfort:hive:agents"

// DelegatedReadContext is a DelegatedJobReadContext as read off the wire. It is a claim of
// the calling service, never a permission.
type DelegatedReadContext struct {
	ActingKind    DelegatedActingKind
	ActorIssuer   string
	ActorSubject  string
	Operation     DelegatedOperation
	HiveProjectID string
	WorkItemID    string
	InstanceID    string
	JobID         string
	Attempt       int32
}

// DelegatedRoute names a delegated read route and the operation it takes.
type DelegatedRoute string

// The routes.
const (
	DelegatedRouteRead     DelegatedRoute = "read"
	DelegatedRouteLog      DelegatedRoute = "log"
	DelegatedRouteArtifact DelegatedRoute = "artifact"
)

// Operation is the one operation r takes.
func (r DelegatedRoute) Operation() DelegatedOperation {
	switch r {
	case DelegatedRouteRead:
		return DelegatedOpReadJob
	case DelegatedRouteLog:
		return DelegatedOpReadLog
	case DelegatedRouteArtifact:
		return DelegatedOpArtifact
	}
	return DelegatedOpUnspecified
}

// DelegatedRefusal is a delegated read refused for one part of its request: Field names it
// (as the Proto contract vectors do).
type DelegatedRefusal struct {
	Field  string
	Reason string
}

func (e *DelegatedRefusal) Error() string { return e.Field + ": " + e.Reason }

// CheckDelegatedContext checks the parts of a delegated read that don't need the job, in the
// order of the contract: context, acting_kind, actor, operation, job_id, then (after the
// project and attempt, which need the job) the route's own fields are checked by
// CheckDelegatedExtras. nil when they pass.
func CheckDelegatedContext(route DelegatedRoute, pathID string, c *DelegatedReadContext) *DelegatedRefusal {
	switch {
	case c == nil:
		return &DelegatedRefusal{"context", "required"}
	case c.ActingKind != ActingHuman && c.ActingKind != ActingAgent:
		return &DelegatedRefusal{"acting_kind", "must be ACTING_PRINCIPAL_KIND_HUMAN or ACTING_PRINCIPAL_KIND_AGENT"}
	case c.ActorIssuer == "" || c.ActorSubject == "":
		return &DelegatedRefusal{"actor", "actor_issuer and actor_subject are required"}
	case c.ActingKind == ActingAgent && c.ActorIssuer != HiveAgentsIssuer:
		return &DelegatedRefusal{"actor", "an agent's actor_issuer is " + HiveAgentsIssuer}
	case c.ActingKind == ActingHuman && c.ActorIssuer == HiveAgentsIssuer:
		return &DelegatedRefusal{"actor", "a person's actor_issuer is their OIDC issuer"}
	case c.Operation != route.Operation() || c.Operation == DelegatedOpUnspecified:
		return &DelegatedRefusal{"operation", "must be the operation of this route"}
	case c.JobID == "" || c.JobID != pathID:
		return &DelegatedRefusal{"job_id", "must equal the job of the path"}
	}
	return nil
}

// CheckDelegatedJob checks the parts that need the stored job: hive_project_id (the stored
// one; a job without a project can't be read here), work_item_id, instance_id and attempt.
func CheckDelegatedJob(c *DelegatedReadContext, job *Job) *DelegatedRefusal {
	switch {
	case c.HiveProjectID == "" || job.HiveProjectID == "" || c.HiveProjectID != job.HiveProjectID:
		return &DelegatedRefusal{"hive_project_id", "must be the job's own project"}
	case c.WorkItemID == "":
		return &DelegatedRefusal{"work_item_id", "required"}
	case c.InstanceID == "":
		return &DelegatedRefusal{"instance_id", "required"}
	case c.Attempt < 1 || int(c.Attempt) != job.Attempt:
		return &DelegatedRefusal{"attempt", "must be the job's current attempt"}
	}
	return nil
}

// CheckDelegatedExtras checks a route's own fields: step and tail for log, name for artifact.
func CheckDelegatedExtras(route DelegatedRoute, step string, tail int32, name string) *DelegatedRefusal {
	switch route {
	case DelegatedRouteLog:
		if tail < 0 {
			return &DelegatedRefusal{"tail", "0 or more"}
		}
		if step == "" {
			return &DelegatedRefusal{"step", "required"}
		}
	case DelegatedRouteArtifact:
		if name == "" {
			return &DelegatedRefusal{"name", "required"}
		}
	}
	return nil
}
