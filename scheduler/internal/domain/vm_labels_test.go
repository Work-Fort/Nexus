// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// VM webhook events carry the VM's labels (VM.AllLabels), so a subscription's label filter
// selects them as it does job events.
func TestWebhookLabelFilterSelectsVMEvents(t *testing.T) {
	labelled := (&rootdomain.VM{Labels: map[string]string{"example.item": "wi_x"}}).AllLabels()
	plain := (&rootdomain.VM{}).AllLabels()
	sels, err := domain.ParseLabelSelectors([]string{"example.item"})
	if err != nil {
		t.Fatal(err)
	}
	filtered := domain.WebhookSubscription{LabelFilter: sels}
	all := domain.WebhookSubscription{}
	for _, typ := range []string{"vm.held", "vm.released", "vm.paused", "vm.resumed"} {
		if !filtered.Wants(typ, labelled) {
			t.Errorf("%s of a labelled VM is not wanted by the filtered subscription", typ)
		}
		if filtered.Wants(typ, plain) {
			t.Errorf("%s of a VM without labels is wanted by the filtered subscription", typ)
		}
		if !all.Wants(typ, labelled) || !all.Wants(typ, plain) {
			t.Errorf("%s is not wanted by a subscription without a filter", typ)
		}
	}
}

// Job and VM labels follow one set of rules.
func TestJobAndVMLabelRulesAgree(t *testing.T) {
	for _, labels := range []map[string]string{{"ok.key/x-1": "v"}, {"bad key": "v"}, {"": "v"}} {
		if got, want := len(domain.ValidateJobLabels(labels)) == 0, rootdomain.ValidateLabels(labels) == nil; got != want {
			t.Errorf("%v: job labels valid %v, VM labels valid %v", labels, got, want)
		}
	}
}

// The VM lifecycle events are types a subscription can ask for: one that asks for vm.created
// gets only that type, and one that asks only for job events gets no VM event.
func TestWebhookSubscriptionSelectsVMLifecycleEvents(t *testing.T) {
	lifecycle := []string{domain.EventVMCreated, domain.EventVMStarted, domain.EventVMStopped, domain.EventVMDeleted, domain.EventVMMoved}
	for _, typ := range lifecycle {
		if !domain.ValidJobEventType(typ) {
			t.Errorf("%s is not a webhook event type", typ)
		}
	}
	in := domain.WebhookInput{URL: "https://receiver.example/hook", Events: []string{domain.EventVMCreated}}
	if _, problems := domain.ValidateWebhookInput(in); len(problems) != 0 {
		t.Fatalf("events [vm.created] refused: %v", problems)
	}
	labels := (&rootdomain.VM{Labels: map[string]string{"example.item": "wi_x"}}).AllLabels()
	created := domain.WebhookSubscription{Events: in.Events}
	jobOnly := domain.WebhookSubscription{Events: []string{domain.EventJobFinished}}
	all := domain.WebhookSubscription{}
	for _, typ := range domain.VMEventTypes() {
		if got, want := created.Wants(typ, labels), typ == domain.EventVMCreated; got != want {
			t.Errorf("subscription to vm.created wants %s: %v, want %v", typ, got, want)
		}
		if jobOnly.Wants(typ, labels) {
			t.Errorf("job-only subscription wants %s", typ)
		}
		if !all.Wants(typ, labels) {
			t.Errorf("subscription without events does not want %s", typ)
		}
	}
	if created.Wants(domain.EventJobFinished, labels) {
		t.Error("subscription to vm.created wants job.finished")
	}
}
