// SPDX-License-Identifier: Apache-2.0

// Package s3stage implements domain.StagingStore on an S3 bucket. The node
// uses its own credentials for upload, download, stat and delete; tasks get
// only pre-signed GET URLs and SigV4 POST form policies whose
// content-length-range makes the store refuse bodies above the caller's limit.
package s3stage
