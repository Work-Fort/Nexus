// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"testing"
)

func TestIsHostNetNSPath(t *testing.T) {
	for _, p := range []string{"", " ", "/proc/1/ns/net", "/proc/self/ns/net", "/proc/thread-self/ns/net", "/proc/1/../1/ns/net"} {
		if !IsHostNetNSPath(p) {
			t.Errorf("%q: want host netns", p)
		}
	}
	for _, p := range []string{"/run/netns/job-1", "/proc/4242424/ns/net", "/var/run/netns/x"} {
		if IsHostNetNSPath(p) {
			t.Errorf("%q: not the host netns", p)
		}
	}
}

func TestRuntimeRouterRefusesHostNetNSOnCloudBroker(t *testing.T) {
	rt := &recordingRuntime{}
	router := NewRuntimeRouter(nil, rt)
	router.SetCloudBroker(true)
	spec := WorkloadSpec{ID: "w1", Image: testDigest, Runtime: RuntimePodman, Network: NetworkSpec{Mode: NetworkNetNS, NetNSPath: "/proc/1/ns/net"}}
	if _, err := router.Run(context.Background(), spec); !errors.Is(err, ErrHostNetworkOnCloudNode) {
		t.Fatalf("want refusal, got %v", err)
	}
	spec.Network.NetNSPath = "/run/netns/job-1"
	if _, err := router.Run(context.Background(), spec); err != nil {
		t.Fatalf("private netns on broker: %v", err)
	}
	if rt.runs != 1 {
		t.Fatalf("runtime ran %d times, want 1", rt.runs)
	}
}

func TestIsHostNetNSPathByIdentity(t *testing.T) {
	orig := netNSIdentity
	t.Cleanup(func() { netNSIdentity = orig })
	ids := map[string]netNSIdent{
		"/proc/1/ns/net":       {dev: 4, ino: 100},
		"/proc/self/ns/net":    {dev: 4, ino: 100},
		"/run/netns/hostalias": {dev: 4, ino: 100},
		"/proc/777/ns/net":     {dev: 4, ino: 100},
		"/run/netns/job-1":     {dev: 4, ino: 200},
	}
	netNSIdentity = func(p string) (netNSIdent, error) {
		if id, ok := ids[p]; ok {
			return id, nil
		}
		return netNSIdent{}, errors.New("no such file")
	}
	for _, p := range []string{"/run/netns/hostalias", "/proc/777/ns/net", "/proc/1/task/1/ns/net", "/proc/self/task/42/ns/net"} {
		if !IsHostNetNSPath(p) {
			t.Errorf("%q: want host netns", p)
		}
	}
	for _, p := range []string{"/run/netns/job-1", "/run/netns/missing", "/proc/9/task/9/ns/net"} {
		if IsHostNetNSPath(p) {
			t.Errorf("%q: not the host netns", p)
		}
	}
}
