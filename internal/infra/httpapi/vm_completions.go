// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"net/http"
	"net/url"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/completions"
)

// VMCompletionsPath completes the /vm slash command's argument: the VMs on this node the
// viewer may see, as a workfort.common.v1.SlashCommandCompletionsResponse.
const VMCompletionsPath = "/v1/commands/completions/vms"

func handleVMCompletions(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q, err := completions.Parse(r)
		if err != nil {
			completions.BadRequest(w, err)
			return
		}
		completions.Write(w, vmCompletions(r.Context(), svc, q))
	}
}

// vmCompletions suggests the VMs inside the viewer's vm_scope (app.VMService.ReadableVMs).
// The inserted id is the VM's name, or its id when it has none; the route always uses the id.
func vmCompletions(ctx context.Context, svc *app.VMService, q completions.Query) []*commonv1.SlashCommandCompletion {
	vms, err := svc.ReadableVMs(ctx, domain.VMFilter{})
	if err != nil {
		return nil
	}
	cands := make([]completions.Candidate, 0, len(vms))
	for _, vm := range vms {
		if vm.ID == "" {
			continue
		}
		id := vm.Name
		if id == "" {
			id = vm.ID
		}
		subtitle := ""
		if vm.Name != "" {
			subtitle = vm.ID
		}
		state := string(vm.State)
		cands = append(cands, completions.Candidate{
			Keys: []string{vm.Name, vm.ID},
			Item: &commonv1.SlashCommandCompletion{
				Id:       id,
				Label:    completions.Clean(id, 120),
				Subtitle: completions.Clean(subtitle, 120),
				Badge:    state,
				Tone:     completions.Tone(state),
				Route:    "/vms/" + url.PathEscape(vm.ID),
			},
		})
	}
	return completions.Rank(q.Q, cands, q.Limit)
}
