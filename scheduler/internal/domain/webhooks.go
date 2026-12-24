// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// Job event types pushed to webhook subscribers (Standard Webhooks, see README "Webhooks").
const (
	EventJobSubmitted      = "job.submitted"
	EventJobStarted        = "job.started"
	EventJobStepFinished   = "job.step_finished"
	EventJobArtifactsReady = "job.artifacts_ready"
	EventJobFinished       = "job.finished"
)

// JobEventTypes lists every job event type, in the order a job sends them.
func JobEventTypes() []string {
	return []string{EventJobSubmitted, EventJobStarted, EventJobStepFinished, EventJobArtifactsReady, EventJobFinished}
}

// VM event types pushed to webhook subscribers. The data is a workfort.nexus.v1.VmEvent.
// The hold events: a VM was held, released, paused or resumed.
const (
	EventVMHeld     = rootdomain.EventVMHeld
	EventVMReleased = rootdomain.EventVMReleased
	EventVMPaused   = rootdomain.EventVMPaused
	EventVMResumed  = rootdomain.EventVMResumed
)

// The VM lifecycle events: a VM was created, started, stopped, deleted or moved to this node.
const (
	EventVMCreated = rootdomain.EventVMCreated
	EventVMStarted = rootdomain.EventVMStarted
	EventVMStopped = rootdomain.EventVMStopped
	EventVMDeleted = rootdomain.EventVMDeleted
	EventVMMoved   = rootdomain.EventVMMoved
)

// VMEventTypes lists every VM event type: the lifecycle events, then the hold events.
func VMEventTypes() []string {
	return []string{EventVMCreated, EventVMStarted, EventVMStopped, EventVMDeleted, EventVMMoved,
		EventVMHeld, EventVMReleased, EventVMPaused, EventVMResumed}
}

// WebhookEventTypes lists every event type a subscription can ask for.
func WebhookEventTypes() []string {
	return append(JobEventTypes(), VMEventTypes()...)
}

// ValidJobEventType reports whether t is a known webhook event type (job or VM).
func ValidJobEventType(t string) bool {
	for _, k := range WebhookEventTypes() {
		if k == t {
			return true
		}
	}
	return false
}

// JobEvent is one thing that happened to a job. Payload is the event's data object: a
// workfort.nexus.v1 job event message (JobSubmitted, JobStarted, JobStepFinished,
// JobArtifactsReady or JobFinished) carrying the common fields (meta, job_id, owner, labels,
// state, at, links) and the type's own.
type JobEvent struct {
	Type    string
	At      time.Time
	Labels  map[string]string
	JobID   string
	Payload proto.Message
}

// JobEventSink takes job events; the webhook dispatcher queues them for its subscribers.
type JobEventSink interface {
	Emit(ctx context.Context, ev JobEvent) error
}

// WebhookSubscription is a receiver of job events. Secret is write-only: it is never put
// into JSON (the create answer carries it once, separately).
type WebhookSubscription struct {
	ID          string          `json:"id"`
	URL         string          `json:"url"`
	Secret      string          `json:"-"`
	LabelFilter []LabelSelector `json:"label_filter"`
	Events      []string        `json:"events"`
	CreatedAt   time.Time       `json:"created_at"`
	Disabled    bool            `json:"disabled"`
	// DisabledReason: why it was disabled (the receiver answered 410 Gone).
	DisabledReason string `json:"disabled_reason,omitempty"`
	// Owner: a principal subject that may replay the subscription's events and read its
	// deliveries without node:admin (its receiver catches up on its own). Empty: admins only.
	Owner string `json:"owner,omitempty"`
}

// Wants reports whether the subscription gets an event of type typ for a job with labels.
func (w WebhookSubscription) Wants(typ string, labels map[string]string) bool {
	if w.Disabled {
		return false
	}
	if len(w.Events) > 0 {
		found := false
		for _, e := range w.Events {
			if e == typ {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return MatchLabels(labels, w.LabelFilter)
}

// WebhookDelivery is one attempt to deliver one event.
type WebhookDelivery struct {
	WebhookID   string     `json:"webhook_id"`
	Type        string     `json:"type"`
	AttemptedAt time.Time  `json:"attempted_at"`
	StatusCode  int        `json:"status_code,omitempty"`
	Error       string     `json:"error,omitempty"`
	NextRetryAt *time.Time `json:"next_retry_at,omitempty"`
	Replay      bool       `json:"replay,omitempty"`
}

// WebhookInput is what an admin gives to create a subscription. An empty Secret is
// generated.
type WebhookInput struct {
	URL         string   `json:"url"`
	Secret      string   `json:"secret,omitempty"`
	LabelFilter []string `json:"label_filter,omitempty"`
	Events      []string `json:"events,omitempty"`
	Owner       string   `json:"owner,omitempty"`
}

// CreatedWebhook is the answer to a create: the subscription and, this one time, its secret.
type CreatedWebhook struct {
	WebhookSubscription
	Secret string `json:"secret"`
}

// WebhookAdmin manages the subscriptions (admin API, CLI).
type WebhookAdmin interface {
	CreateWebhook(ctx context.Context, in WebhookInput) (CreatedWebhook, error)
	ListWebhooks(ctx context.Context) ([]WebhookSubscription, error)
	GetWebhook(ctx context.Context, id string) (WebhookSubscription, error)
	DeleteWebhook(ctx context.Context, id string) error
	// ReplayWebhook queues every retained event after the event id after to be sent again,
	// in order; it returns how many.
	ReplayWebhook(ctx context.Context, id, after string) (int, error)
	WebhookDeliveries(ctx context.Context, id string, limit int) ([]WebhookDelivery, error)
}

// ValidateWebhookInput checks a create request and returns the parsed label filter.
func ValidateWebhookInput(in WebhookInput) ([]LabelSelector, []string) {
	var errs []string
	u, err := url.Parse(strings.TrimSpace(in.URL))
	switch {
	case in.URL == "":
		errs = append(errs, "url: required")
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "":
		errs = append(errs, "url: an absolute http:// or https:// URL")
	case u.User != nil:
		errs = append(errs, "url: no user information (sign with the secret instead)")
	case len(in.URL) > 2048:
		errs = append(errs, "url: at most 2048 characters")
	}
	if in.Secret != "" && !ValidWebhookSecret(in.Secret) {
		errs = append(errs, "secret: whsec_ followed by the base64 of 24 to 64 random bytes")
	}
	if o := in.Owner; o != "" && (strings.TrimSpace(o) != o || len(o) > 256 || ctrlRE.MatchString(o)) {
		errs = append(errs, "owner: a principal subject: at most 256 characters, no control characters or surrounding spaces")
	}
	sels, err := ParseLabelSelectors(in.LabelFilter)
	if err != nil {
		errs = append(errs, err.Error())
	}
	seen := map[string]bool{}
	for _, e := range in.Events {
		if !ValidJobEventType(e) {
			errs = append(errs, fmt.Sprintf("events: %q is not one of %s", ctrlRE.ReplaceAllString(trunc(e, 40), "?"), strings.Join(WebhookEventTypes(), ", ")))
		}
		if seen[e] {
			errs = append(errs, fmt.Sprintf("events: %s twice", e))
		}
		seen[e] = true
	}
	return sels, errs
}

// WebhookSecretPrefix starts every Standard Webhooks symmetric secret.
const WebhookSecretPrefix = "whsec_"

// ValidWebhookSecret reports whether s is whsec_ and the standard base64 of 24 to 64 bytes.
func ValidWebhookSecret(s string) bool {
	raw, ok := strings.CutPrefix(s, WebhookSecretPrefix)
	if !ok {
		return false
	}
	n, err := decodedLen(raw)
	return err == nil && n >= 24 && n <= 64
}

// JobLinks builds the API and web links of a job from the daemon's public URL; without one
// they are relative.
func JobLinks(publicURL, id string) map[string]string {
	base := strings.TrimRight(publicURL, "/")
	esc := url.PathEscape(id)
	return map[string]string{"api": base + "/v1/jobs/" + esc, "web": base + "/#/job/" + esc}
}

func decodedLen(b64 string) (int, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	return len(raw), err
}

// WebhookEventRecord is one stored event of a subscription.
type WebhookEventRecord struct {
	SubscriptionID string
	Seq            int64
	WebhookID      string
	Type           string
	Body           []byte
	CreatedAt      time.Time
	Status         string // pending, delivered, failed
	Attempts       int
}

// Webhook event statuses.
const (
	WebhookPending   = "pending"
	WebhookDelivered = "delivered"
	WebhookFailed    = "failed"
)

// WebhookEventID is the Standard Webhooks id (webhook-id) of a subscription's event seq. The
// sequence number is zero-padded, so the ids of one subscription sort in the order they were
// queued, as strings too.
func WebhookEventID(subscriptionID string, seq int64) string {
	return fmt.Sprintf("msg_%s_%012d", strings.TrimPrefix(subscriptionID, "wh_"), seq)
}

// WebhookEventSeq reads the sequence number back from an event id of the subscription. A
// bare number is taken as the sequence number itself.
func WebhookEventSeq(subscriptionID, id string) (int64, error) {
	rest := id
	if p := "msg_" + strings.TrimPrefix(subscriptionID, "wh_") + "_"; strings.HasPrefix(id, p) {
		rest = id[len(p):]
	}
	n, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || n < 0 || rest == "" || rest[0] == '+' {
		return 0, &ValidationError{Problems: []string{"after: an event id of this subscription (webhook-id) or its sequence number"}}
	}
	return n, nil
}
