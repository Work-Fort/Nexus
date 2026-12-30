// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/charmbracelet/log"
	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// Keyed creates and conditional cleanup (workfort.nexus.v1
// keyed_create_api.proto). Refused calls answer
// workfort.common.v1.ProvisioningError.

// provisioningError is workfort.common.v1.ProvisioningError.
type provisioningError struct {
	status  int
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

func (e *provisioningError) Error() string  { return e.Code + ": " + e.Message }
func (e *provisioningError) GetStatus() int { return e.status }

func newProvisioningError(status int, code, msg string) *provisioningError {
	return &provisioningError{status: status, Code: "PROVISIONING_ERROR_CODE_" + code, Message: msg}
}

// errKeyOnLegacyCreate refuses an idempotency key on a route that would
// ignore it.
func errKeyOnLegacyCreate(keyed string) error {
	return newCodedError(http.StatusBadRequest, "idempotency_key_unsupported",
		"idempotency_key is only accepted on POST "+keyed)
}

// mapKeyedError maps an error of a keyed route to a ProvisioningError.
// Errors no code fits keep their usual answer.
func mapKeyedError(err error) error {
	switch {
	case errors.Is(err, app.ErrIdempotencyConflict):
		return newProvisioningError(http.StatusConflict, "IDEMPOTENCY_CONFLICT", "the idempotency key was used for a different request")
	case errors.Is(err, app.ErrOutcomeUnknown):
		return newProvisioningError(http.StatusConflict, "OUTCOME_UNKNOWN", "the outcome of the create with this key is not known; reconcile, never create again")
	case errors.Is(err, app.ErrKeyedResourceGone):
		return newProvisioningError(http.StatusConflict, "RESOURCE_CHANGED", "the resource this key created no longer exists")
	case errors.Is(err, domain.ErrKeyedInUse):
		return newProvisioningError(http.StatusConflict, "RESOURCE_IN_USE", "the resource is or was used")
	case errors.Is(err, domain.ErrKeyedChanged):
		return newProvisioningError(http.StatusConflict, "RESOURCE_CHANGED", "another key created the resource, or it changed since")
	case errors.Is(err, domain.ErrKeyedFenced):
		return newProvisioningError(http.StatusConflict, "OPERATION_IN_PROGRESS", "the resource is being removed")
	case errors.Is(err, domain.ErrAlreadyExists):
		return newProvisioningError(http.StatusConflict, "RESOURCE_NAME_TAKEN", "the name belongs to another resource")
	case errors.Is(err, domain.ErrForbidden):
		return newProvisioningError(http.StatusForbidden, "DELEGATION_DENIED", "the caller may not do this")
	case errors.Is(err, domain.ErrUnavailable):
		return newProvisioningError(http.StatusServiceUnavailable, "UNAVAILABLE", "the service is unavailable; retry with the same key")
	}
	return mapDomainError(err)
}

// requestHash hashes a normalized request: v marshalled by encoding/json
// (fixed field order, sorted map keys), with the key and secret inputs
// already cleared by the caller.
func requestHash(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// KeyedDriveOutput is workfort.nexus.v1.CreateDriveResponse.
type KeyedDriveOutput struct {
	Body struct {
		Drive    driveResponse `json:"drive"`
		Revision string        `json:"revision"`
	}
}

// KeyedVMOutput is workfort.nexus.v1.CreateVmResponse.
type KeyedVMOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		VM       vmResponse `json:"vm"`
		Revision string     `json:"revision"`
		// ExecToken is only in the first answer, when exec_token asked for it.
		ExecToken *execTokenGrantBody `json:"exec_token,omitempty"`
	}
}

// ConditionalDeleteDriveInput is POST /v1/keyed/drives/{drive_id}/conditional-delete.
type ConditionalDeleteDriveInput struct {
	ID   string `path:"drive_id"`
	Body conditionalDeleteBody
}

// ConditionalDeleteVMInput is POST /v1/keyed/vms/{vm_id}/conditional-delete.
type ConditionalDeleteVMInput struct {
	ID   string `path:"vm_id"`
	Body conditionalDeleteBody
}

type conditionalDeleteBody struct {
	IdempotencyKey         string     `json:"idempotency_key"`
	DriveID                string     `json:"drive_id,omitempty"`
	VMID                   string     `json:"vm_id,omitempty"`
	ExpectedIdempotencyKey string     `json:"expected_idempotency_key"`
	ExpectedRevision       protoInt64 `json:"expected_revision" doc:"Revision CreateDriveResponse or CreateVmResponse returned: a ProtoJSON int64, a JSON string (\"1\") or a number (1)"`
}

// protoInt64 is a ProtoJSON int64: it decodes from a JSON string ("1"), as
// ProtoJSON writes int64, or from a JSON number (1).
type protoInt64 int64

// UnmarshalJSON accepts a JSON string or number holding an int64.
func (v *protoInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		s = str
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("expected_revision: not an int64: %w", err)
	}
	*v = protoInt64(n)
	return nil
}

// Schema describes a ProtoJSON int64: an integer or a decimal string.
func (protoInt64) Schema(huma.Registry) *huma.Schema {
	return &huma.Schema{OneOf: []*huma.Schema{
		{Type: huma.TypeInteger, Format: "int64"},
		{Type: huma.TypeString, Pattern: "^-?[0-9]+$"},
	}}
}

// ConditionalDeleteDriveOutput is ConditionalDeleteDriveResponse.
type ConditionalDeleteDriveOutput struct {
	Body struct {
		DriveID        string `json:"drive_id"`
		AlreadyRemoved bool   `json:"already_removed,omitempty"`
	}
}

// ConditionalDeleteVMOutput is ConditionalDeleteVmResponse.
type ConditionalDeleteVMOutput struct {
	Body struct {
		VMID           string `json:"vm_id"`
		AlreadyRemoved bool   `json:"already_removed,omitempty"`
	}
}

func registerKeyedRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "keyed-create-drive",
		Method:        http.MethodPost,
		Path:          "/v1/keyed/drives",
		Summary:       "Create a drive at most once per idempotency key",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Drives"},
	}, func(ctx context.Context, input *CreateDriveInput) (*KeyedDriveOutput, error) {
		key := input.Body.IdempotencyKey
		owner, err := svc.KeyedOwner(ctx, input.Body.Owner)
		if err != nil {
			return nil, mapKeyedError(err)
		}
		norm := input.Body
		norm.IdempotencyKey = ""
		norm.Owner = owner
		hash, err := requestHash(norm)
		if err != nil {
			return nil, mapKeyedError(err)
		}
		rec, _, err := svc.KeyedCreate(ctx, app.KeyedCreateParams{
			Owner: owner, Operation: "create-drive", Kind: domain.KeyedKindDrive, Key: key, RequestHash: hash,
			Tags: input.Body.Tags,
		}, func(ctx context.Context) (string, error) {
			d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
				Owner: input.Body.Owner, Name: input.Body.Name, Size: input.Body.Size,
				MountPath: input.Body.MountPath, Tags: input.Body.Tags,
			})
			if err != nil {
				return "", err
			}
			return d.ID, nil
		})
		if err != nil {
			return nil, mapKeyedError(err)
		}
		// A replay is authorized again: the caller must still read it.
		d, err := svc.GetDrive(ctx, rec.ResourceID)
		if errors.Is(err, domain.ErrNotFound) {
			return nil, mapKeyedError(app.ErrKeyedResourceGone)
		}
		if err != nil {
			return nil, mapKeyedError(err)
		}
		out := &KeyedDriveOutput{}
		out.Body.Drive = annotatedDriveResponse(ctx, svc, d)
		out.Body.Revision = strconv.FormatInt(rec.CreateRevision, 10)
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "keyed-create-vm",
		Method:        http.MethodPost,
		Path:          "/v1/keyed/vms",
		Summary:       "Create a VM at most once per idempotency key",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, input *CreateVMInput) (*KeyedVMOutput, error) {
		key := input.Body.IdempotencyKey
		if err := checkExecTokenFields(input); err != nil {
			if files, ferr := toSecretFiles(input.Body.SecretFiles); ferr == nil {
				domain.WipeSecretFiles(files)
			}
			return nil, mapKeyedError(err)
		}
		owner, err := svc.KeyedOwner(ctx, input.Body.Owner)
		if err != nil {
			if files, ferr := toSecretFiles(input.Body.SecretFiles); ferr == nil {
				domain.WipeSecretFiles(files)
			}
			return nil, mapKeyedError(err)
		}
		norm := input.Body
		norm.IdempotencyKey = ""
		norm.Owner = owner
		// Normalized (deduplicated, first-seen order kept), so a replay that
		// only repeats classes matches; other classes or the same classes in
		// another order conflict.
		dc, err := app.NormalizeVMDeviceClasses(input.Body.DeviceClasses)
		if err != nil {
			if files, ferr := toSecretFiles(input.Body.SecretFiles); ferr == nil {
				domain.WipeSecretFiles(files)
			}
			return nil, mapDomainError(err)
		}
		norm.DeviceClasses = nil
		for _, c := range dc {
			norm.DeviceClasses = append(norm.DeviceClasses, string(c))
		}
		// Secret content stays out of the stored request: a replay with other
		// content is not a conflict and returns the first VM.
		norm.SecretFiles = make([]secretFileBody, len(input.Body.SecretFiles))
		for i, f := range input.Body.SecretFiles {
			f.ContentB64 = ""
			norm.SecretFiles[i] = f
		}
		hash, err := requestHash(norm)
		if err != nil {
			return nil, mapKeyedError(err)
		}
		created := false
		rec, _, err := svc.KeyedCreate(ctx, app.KeyedCreateParams{
			Owner: owner, Operation: "create-vm", Kind: domain.KeyedKindVM, Key: key, RequestHash: hash,
			Tags: input.Body.Tags,
		}, func(ctx context.Context) (string, error) {
			// Before the create does anything, and not for a replay.
			if input.Body.ExecToken {
				if err := svc.CheckNewVMExecToken(ctx, input.Body.Name, owner, input.Body.RunsAs, input.Body.Tags); err != nil {
					return "", err
				}
			}
			created = true
			vm, err := createVMFromInput(ctx, svc, input)
			if err != nil {
				return "", err
			}
			return vm.ID, nil
		})
		if !created {
			// A replay never installs the secret files it carries.
			if files, ferr := toSecretFiles(input.Body.SecretFiles); ferr == nil {
				domain.WipeSecretFiles(files)
			}
		}
		if err != nil {
			return nil, mapKeyedError(err)
		}
		vm, err := svc.GetVM(ctx, rec.ResourceID)
		if errors.Is(err, domain.ErrNotFound) {
			return nil, mapKeyedError(app.ErrKeyedResourceGone)
		}
		if err != nil {
			return nil, mapKeyedError(err)
		}
		out := &KeyedVMOutput{}
		out.Body.VM = vmToResponse(svc, vm)
		out.Body.Revision = strconv.FormatInt(rec.CreateRevision, 10)
		if created && input.Body.ExecToken {
			// The VM exists, so a failure here is no failed create: like a
			// lost answer, the creator revokes and mints again.
			grant, err := svc.MintExecToken(ctx, vm.ID, input.Body.ExecTokenTTLSec)
			if err != nil {
				log.Warn("no exec token for a new vm", "vm", vm.ID, "err", err)
				return out, nil
			}
			out.CacheControl, out.Body.ExecToken = noStore, execTokenGrantToBody(grant)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "keyed-conditional-delete-drive",
		Method:      http.MethodPost,
		Path:        "/v1/keyed/drives/{drive_id}/conditional-delete",
		Summary:     "Remove a drive a keyed create made, if it was never used or changed",
		Tags:        []string{"Drives"},
	}, func(ctx context.Context, input *ConditionalDeleteDriveInput) (*ConditionalDeleteDriveOutput, error) {
		gone, err := conditionalDelete(ctx, svc, domain.KeyedKindDrive, input.ID, input.Body.DriveID, &input.Body)
		if err != nil {
			return nil, err
		}
		out := &ConditionalDeleteDriveOutput{}
		out.Body.DriveID, out.Body.AlreadyRemoved = input.ID, gone
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "keyed-conditional-delete-vm",
		Method:      http.MethodPost,
		Path:        "/v1/keyed/vms/{vm_id}/conditional-delete",
		Summary:     "Remove a VM a keyed create made, if it was never started or changed",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *ConditionalDeleteVMInput) (*ConditionalDeleteVMOutput, error) {
		gone, err := conditionalDelete(ctx, svc, domain.KeyedKindVM, input.ID, input.Body.VMID, &input.Body)
		if err != nil {
			return nil, err
		}
		out := &ConditionalDeleteVMOutput{}
		out.Body.VMID, out.Body.AlreadyRemoved = input.ID, gone
		return out, nil
	})
}

func conditionalDelete(ctx context.Context, svc *app.VMService, kind, pathID, bodyID string, body *conditionalDeleteBody) (bool, error) {
	if body.IdempotencyKey == "" || len(body.IdempotencyKey) > app.MaxIdempotencyKeyLen {
		return false, newCodedError(http.StatusBadRequest, "validation", "idempotency_key is required, at most 128 characters")
	}
	if bodyID != "" && bodyID != pathID {
		return false, newCodedError(http.StatusBadRequest, "validation", "the ID in the body differs from the path")
	}
	rev := int64(body.ExpectedRevision)
	if rev <= 0 {
		return false, newCodedError(http.StatusBadRequest, "validation", "expected_revision is required")
	}
	gone, err := svc.ConditionalDelete(ctx, kind, pathID, body.IdempotencyKey, body.ExpectedIdempotencyKey, rev)
	if err != nil {
		return false, mapKeyedError(err)
	}
	return gone, nil
}
