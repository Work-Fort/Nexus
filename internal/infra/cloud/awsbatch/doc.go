// SPDX-License-Identifier: Apache-2.0

// Package awsbatch implements a cloud pool's domain.WorkloadRuntime on AWS
// Batch (design docs/byoc-cloud-runtime-design.md, 7.8). Nexus creates only
// job definitions; the job queue, compute environment, roles, log group and
// staging bucket belong to the operator. Each provider service is used through
// a narrow interface (BatchAPI, LogsAPI) so tests substitute fakes.
//
// Credentials come only from a credential helper: HelperConfig builds the
// aws.Config by hand from one named config file (credential_process, or a
// role_arn assumed from a source_profile chain ending in one) and never reads
// environment keys, the shared credentials file or the metadata service.
package awsbatch
