// SPDX-License-Identifier: Apache-2.0

package awsbatch

import (
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
)

// HelperConfig builds an aws.Config whose credentials come only from the
// credential helper of p, a profile already validated by credentials.Check:
// the helper's credential_process, then each of p.Roles assumed in turn. It
// applies no profile rules of its own and reads nothing else: no environment
// variables (AWS_ACCESS_KEY_ID, AWS_PROFILE, ...), no shared credentials file
// and no instance metadata service, so static keys are never picked up.
func HelperConfig(p *credentials.Profile, region string) (aws.Config, error) {
	if region == "" {
		return aws.Config{}, errors.New("aws credentials: region is required")
	}
	if p == nil || p.CredentialProcess == "" {
		return aws.Config{}, errors.New("aws credentials: profile has no credential helper; validate it with credentials.Check first")
	}
	var provider aws.CredentialsProvider = processcreds.NewProvider(p.CredentialProcess)
	for _, r := range p.Roles {
		client := sts.New(sts.Options{Region: region, Credentials: aws.NewCredentialsCache(provider)})
		provider = stscreds.NewAssumeRoleProvider(client, r.ARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = r.SessionName
			o.Duration = r.Duration
			if r.ExternalID != "" {
				o.ExternalID = aws.String(r.ExternalID)
			}
		})
	}
	return aws.Config{Region: region, Credentials: aws.NewCredentialsCache(provider)}, nil
}
