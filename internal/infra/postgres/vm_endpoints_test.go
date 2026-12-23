// SPDX-License-Identifier: Apache-2.0

package postgres_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestStoreVMProjectAndEndpoints(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	eps := []domain.VMEndpoint{
		{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{"metrics"}, Path: "/m"},
		{Name: "ui", Port: 8080, Protocol: "https", Roles: []string{"ui"}},
	}
	vm := &domain.VM{
		ID: "vm-ep", Name: "ep", State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		ProjectID: "prj_1", Endpoints: eps,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	plain := &domain.VM{
		ID: "vm-plain-ep", Name: "plain-ep", State: domain.VMStateCreated, Image: "alpine:latest", Runtime: "runc",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: time.Now().UTC(),
	}
	for _, v := range []*domain.VM{vm, plain} {
		if err := s.Create(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Get(ctx, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	byRef, err := s.Resolve(ctx, vm.Name)
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.List(ctx, domain.VMFilter{})
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]*domain.VM{}
	for _, v := range all {
		listed[v.ID] = v
	}
	for _, v := range []*domain.VM{got, byRef, listed[vm.ID]} {
		if v.ProjectID != "prj_1" || !reflect.DeepEqual(v.Endpoints, eps) {
			t.Fatalf("project %q endpoints %+v, want prj_1 %+v", v.ProjectID, v.Endpoints, eps)
		}
	}
	if p := listed[plain.ID]; p.ProjectID != "" || p.Endpoints != nil {
		t.Fatalf("plain VM project %q endpoints %+v", p.ProjectID, p.Endpoints)
	}
}
