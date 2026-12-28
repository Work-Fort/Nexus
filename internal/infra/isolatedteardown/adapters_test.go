// SPDX-License-Identifier: Apache-2.0

package isolatedteardown

import (
	"context"
	"testing"

	"github.com/containerd/containerd/api/services/tasks/v1"
	containerd "github.com/containerd/containerd/v2/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeTasks struct {
	tasks.TasksClient
	err error
}

func (f fakeTasks) Get(context.Context, *tasks.GetRequest, ...grpc.CallOption) (*tasks.GetResponse, error) {
	return &tasks.GetResponse{}, f.err
}

func TestTaskExistsAsksTaskService(t *testing.T) {
	for name, c := range map[string]struct {
		err             error
		exists, failing bool
	}{
		"present":     {exists: true},
		"not found":   {err: status.Error(codes.NotFound, "no task")},
		"unavailable": {err: status.Error(codes.Unavailable, "down"), failing: true},
	} {
		t.Run(name, func(t *testing.T) {
			cl, err := containerd.New("", containerd.WithServices(containerd.WithTaskClient(fakeTasks{err: c.err})))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Containerd{Client: cl}.TaskExists(context.Background(), "nexus", "id")
			if got != c.exists || (err != nil) != c.failing {
				t.Fatal(got, err)
			}
		})
	}
}
