// SPDX-License-Identifier: Apache-2.0
package workspace

import (
	"errors"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// None is the workspace root of a machine that has none: it is empty, is no RAM disk, and
// nothing can be made in it, so a build that is not a cloud build is refused.
type None struct{}

var _ domain.BuildWorkspaces = None{}

var errNone = errors.New("this machine has no build workspaces")

func (None) IsRAM() (bool, error)              { return false, nil }
func (None) List() ([]domain.Workspace, error) { return nil, nil }
func (None) Path(name string) string           { return name }
func (None) Make(string) error                 { return errNone }
func (None) Touch(string) error                { return errNone }
func (None) Remove(string) error               { return nil }
func (None) Collect(domain.ArtifactRequest) ([]domain.Artifact, error) {
	return nil, errNone
}
