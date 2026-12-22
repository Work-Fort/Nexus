// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func TestCloudPoolsSectionPutGetNotifyImport(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store: st,
		ValidateDBConfig: func(snap domain.DBConfigSnapshot) error {
			ps, err := domain.ParseCloudPools(snap.CloudPools)
			if err != nil {
				return err
			}
			for n, p := range ps {
				if err := p.Validate(n); err != nil {
					return err
				}
			}
			return nil
		},
	})
	ctx := context.Background()
	var got []domain.CloudPools
	svc.OnCloudPoolsChange(func(p domain.CloudPools) { got = append(got, p) })

	body := json.RawMessage(`{"burst":{"account":"main","provider":"aws-batch","max_concurrent":2,"max_job_minutes":60,
"limits":{"vcpus":4,"memory_gib":16,"gpus":0,"disk_gib":40},"image_prefixes":["registry.example.com/team/"],
"stager_image":"registry.example.com/team/stager@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
"staging":{"kind":"s3","bucket":"b"},"aws_batch":{"job_queue":"q","platform":"fargate"}}}`)
	if err := svc.PutConfigSection(ctx, domain.ConfigSectionCloudPools, body); err != nil {
		t.Fatalf("put: %v", err)
	}
	if len(got) != 1 || got[0]["burst"] == nil || got[0]["burst"].MaxConcurrent != 2 {
		t.Fatalf("change notification: %+v", got)
	}
	raw, ok, err := svc.GetConfigSection(ctx, domain.ConfigSectionCloudPools)
	if err != nil || !ok || len(raw) == 0 {
		t.Fatalf("get: %s %v %v", raw, ok, err)
	}
	bad := json.RawMessage(`{"burst":{"account":"main","provider":"aws-batch","max_concurrent":0}}`)
	if err := svc.PutConfigSection(ctx, domain.ConfigSectionCloudPools, bad); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("invalid pool err = %v", err)
	}
	if len(got) != 1 {
		t.Fatal("refused PUT must not notify")
	}
	snap, err := svc.GetDBConfig(ctx)
	if err != nil || len(snap.CloudPools) == 0 {
		t.Fatalf("export lacks cloud_pools: %v", err)
	}
	if _, err := svc.ImportDBConfig(ctx, domain.DBConfigSnapshot{CloudPools: json.RawMessage(`{}`)}, true); err != nil {
		t.Fatalf("import: %v", err)
	}
	if len(got) != 2 || len(got[1]) != 0 {
		t.Fatalf("import must notify the emptied section: %+v", got)
	}
}
