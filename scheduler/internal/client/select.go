package client

import (
	"context"
	"fmt"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// SelectMachines returns the machines of ms whose labels match the selector text (Kubernetes
// label selector syntax, see package labels). It asks every machine for its queue first, so
// the daemon's own machine.labels count, laid over the ones machines.yaml gives; a machine that
// does not answer is judged by the labels of the file alone. Nothing matching is an error that
// lists the machines with their labels.
func SelectMachines(ctx context.Context, ms []Machine, text string) ([]Machine, error) {
	sel, err := labels.Parse(text)
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, fmt.Errorf("--selector needs machines.yaml listing the machines (see nexus machines)")
	}
	rows := Health(ctx, ms, "")
	var out []Machine
	for i, mc := range ms {
		mc.Labels = rows[i].Labels
		if sel.Matches(labels.Set(mc.Labels)) {
			out = append(out, mc)
		}
	}
	if len(out) == 0 {
		var have []string
		for i, r := range rows {
			have = append(have, fmt.Sprintf("%s [%s]", ms[i].Name, labels.Set(r.Labels)))
		}
		return nil, fmt.Errorf("no machine matches selector %q (machines: %s)", text, strings.Join(have, ", "))
	}
	return out, nil
}

// OneMachine returns the only machine of ms, or an error that names the several.
func OneMachine(ms []Machine, text string) (Machine, error) {
	if len(ms) == 1 {
		return ms[0], nil
	}
	names := make([]string, len(ms))
	for i, m := range ms {
		names[i] = m.Name
	}
	return Machine{}, fmt.Errorf("selector %q matches %d machines (%s); this needs exactly one: narrow the selector or name one with --machine", text, len(ms), strings.Join(names, ", "))
}
