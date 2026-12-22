// SPDX-License-Identifier: Apache-2.0

// Package awsbatch implements a cloud pool's domain.WorkloadRuntime on AWS
// Batch (design docs/byoc-cloud-runtime-design.md, 7.8). Nexus creates only
// job definitions; the job queue, compute environment, roles, log group and
// staging bucket belong to the operator. Each provider service is used through
// a narrow interface (BatchAPI, LogsAPI) so tests substitute fakes.
//
// Credentials come only from a credential helper: credentials.Check validates
// one named config file (credential_process, or a role_arn assumed from a
// source_profile chain ending in one) and HelperConfig builds the aws.Config
// by hand from the profile it returns, never reading environment keys, the
// shared credentials file or the metadata service.
package awsbatch
