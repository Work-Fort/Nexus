// SPDX-License-Identifier: Apache-2.0

// Package awsfake is an in-process HTTP server that speaks the small subset
// of the AWS Batch (REST-JSON), CloudWatch Logs (JSON 1.1) and S3
// (path-style REST-XML plus browser POST form uploads) APIs the AWS Batch
// cloud adapter uses. It is the "fake provider" of the end-to-end harness:
// point real SDK clients at Server.URL and drive job lifecycles from the
// test with SetState and AppendLog. Request signatures are ignored. It
// never makes a network call of its own and no wall clock drives state.
package awsfake
