// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
)

func TestSendArgsAndCancelledContext(t *testing.T) {
	t.Parallel()
	if got := SendArgs("/snap/s2", ""); !slices.Equal(got, []string{"send", "/snap/s2"}) {
		t.Fatalf("full SendArgs = %v", got)
	}
	if got := SendArgs("/snap/s2", "/snap/s1"); !slices.Equal(got, []string{"send", "-p", "/snap/s1", "/snap/s2"}) {
		t.Fatalf("incremental SendArgs = %v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var buf bytes.Buffer
	if err := SendContext(ctx, "/nonexistent", "", &buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from SendContext, got %v", err)
	}
	if err := ReceiveContext(ctx, "/nonexistent", &buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ReceiveContext, got %v", err)
	}
}
