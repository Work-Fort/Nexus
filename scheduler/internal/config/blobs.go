// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
)

// Backends of scheduler.blobs.
const (
	BlobsFilesystem = "filesystem"
	BlobsDatabase   = "database"
)

// defaultMaxJobMiB is as much as a cloud task's outputs may be.
const defaultMaxJobMiB = 4096

// BlobsConfig says where bundles, and the logs, outputs and spans of ended jobs, are kept.
type BlobsConfig struct {
	// Backend: "filesystem" (default), under results_root and the bundles directory beside
	// the database, or "database", in db (SQLite or PostgreSQL).
	Backend string `koanf:"backend"`
	// MaxJobMiB: a job with more files than this keeps them under results_root (default 4096).
	MaxJobMiB int64 `koanf:"max_job_mib"`
}

// InDatabase reports whether the backend is the database.
func (b BlobsConfig) InDatabase() bool { return b.Backend == BlobsDatabase }

// MaxJobBytes is max_job_mib in bytes.
func (b BlobsConfig) MaxJobBytes() int64 {
	if b.MaxJobMiB == 0 {
		return defaultMaxJobMiB << 20
	}
	return b.MaxJobMiB << 20
}

func (b BlobsConfig) validate() error {
	switch b.Backend {
	case "", BlobsFilesystem, BlobsDatabase:
	default:
		return fmt.Errorf("config: blobs.backend: %s or %s, not %q", BlobsFilesystem, BlobsDatabase, b.Backend)
	}
	if b.MaxJobMiB < 0 || b.MaxJobMiB > 1<<40 {
		return errors.New("config: blobs.max_job_mib: 1 or more (0: the default)")
	}
	return nil
}
