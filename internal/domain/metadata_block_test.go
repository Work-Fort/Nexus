// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

type fakeDeclarer []string

func (f fakeDeclarer) MetadataAddresses() []string { return f }

func TestMetadataBlockAddressesMergesProviders(t *testing.T) {
	got, err := MetadataBlockAddresses(fakeDeclarer{"fd00:ec2:0::254", "fd00:aaaa::1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"169.254.169.254", "fd00:aaaa::1", "fd00:ec2::254"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestNormalizeMetadataAddressesRejectsInvalid(t *testing.T) {
	for _, bad := range []string{"169.254.169.254/32", "nope", "fe80::1%eth0"} {
		if _, err := NormalizeMetadataAddresses([]string{bad}); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: want ErrValidation, got %v", bad, err)
		}
	}
}

func TestCheckHostNetworkAllowed(t *testing.T) {
	if err := CheckHostNetworkAllowed(false, true, "engine", "e"); err != nil {
		t.Fatalf("non-cloud node: %v", err)
	}
	if err := CheckHostNetworkAllowed(true, false, "engine", "e"); err != nil {
		t.Fatalf("bridge network: %v", err)
	}
	err := CheckHostNetworkAllowed(true, true, "engine", "e")
	if !errors.Is(err, ErrHostNetworkOnCloudNode) || !errors.Is(err, ErrValidation) {
		t.Fatalf("want refusal, got %v", err)
	}
}

type recordingRuntime struct{ runs int }

func (r *recordingRuntime) Kind() RuntimeKind { return RuntimePodman }
func (r *recordingRuntime) Run(context.Context, WorkloadSpec) (WorkloadHandle, error) {
	r.runs++
	return nil, nil
}
func (r *recordingRuntime) Status(context.Context, string) (WorkloadStatus, error) {
	return WorkloadStatus{}, nil
}
func (r *recordingRuntime) Logs(context.Context, string, int, int64) ([]byte, error) { return nil, nil }
func (r *recordingRuntime) Stop(context.Context, string, time.Duration) error        { return nil }
func (r *recordingRuntime) Teardown(context.Context, string) error                   { return nil }
func (r *recordingRuntime) List(context.Context, map[string]string) ([]WorkloadStatus, error) {
	return nil, nil
}

func TestRuntimeRouterRefusesHostNetworkOnCloudBroker(t *testing.T) {
	rt := &recordingRuntime{}
	router := NewRuntimeRouter(nil, rt)
	spec := WorkloadSpec{ID: "w1", Image: testDigest, Runtime: RuntimePodman, Network: NetworkSpec{Mode: NetworkHost}}
	if _, err := router.Run(context.Background(), spec); err != nil {
		t.Fatalf("non-broker host network: %v", err)
	}
	router.SetCloudBroker(true)
	if _, err := router.Run(context.Background(), spec); !errors.Is(err, ErrHostNetworkOnCloudNode) {
		t.Fatalf("want refusal, got %v", err)
	}
	spec.Network.Mode = NetworkDefault
	if _, err := router.Run(context.Background(), spec); err != nil {
		t.Fatalf("bridge network on broker: %v", err)
	}
	if rt.runs != 2 {
		t.Fatalf("runtime ran %d times, want 2", rt.runs)
	}
}

func TestCheckInstanceMetadataOptions(t *testing.T) {
	cases := []struct {
		name               string
		instance, readable bool
		opts               InstanceMetadataOptions
		want               MetadataCheckStatus
		required           bool
	}{
		{"not instance", false, true, InstanceMetadataOptions{}, MetadataCheckSkipped, false},
		{"unreadable", true, false, InstanceMetadataOptions{}, MetadataCheckWarning, false},
		{"good", true, true, InstanceMetadataOptions{TokensRequired: true, HopLimit: 1}, MetadataCheckOK, true},
		{"hop 2", true, true, InstanceMetadataOptions{TokensRequired: true, HopLimit: 2}, MetadataCheckFailed, true},
		{"tokenless", true, true, InstanceMetadataOptions{HopLimit: 1}, MetadataCheckFailed, true},
	}
	for _, c := range cases {
		r := CheckInstanceMetadataOptions(c.instance, c.readable, c.opts)
		if r.Status != c.want || r.Required != c.required {
			t.Errorf("%s: got %+v", c.name, r)
		}
	}
}

func TestCheckMetadataBlockInstalled(t *testing.T) {
	want := []string{"169.254.169.254", "fd00:ec2::254"}
	if r := CheckMetadataBlockInstalled(want, want); r.Status != MetadataCheckOK || !r.Required {
		t.Fatalf("got %+v", r)
	}
	if r := CheckMetadataBlockInstalled(want, want[:1]); r.Status != MetadataCheckFailed {
		t.Fatalf("got %+v", r)
	}
	if r := CheckMetadataBlockInstalled(nil, nil); r.Status != MetadataCheckFailed {
		t.Fatalf("got %+v", r)
	}
}
