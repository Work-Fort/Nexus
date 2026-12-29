// SPDX-License-Identifier: Apache-2.0
package domain

// DriveStorageReading is one measurement of the VM service's drives and drive
// snapshots for storage usage (GET /v1/storage/usage). Bytes are measured on
// disk, never a drive's requested size.
type DriveStorageReading struct {
	Drives []DriveStorageEntry
	// Unmeasured: part of the VM service's storage has no measurement (a cold
	// drive, a backend without usage numbers, VM root filesystems, or drives
	// held by another node).
	Unmeasured bool
	// Unavailable: a measurement or the drive store failed.
	Unavailable bool
}

// DriveStorageEntry is one drive (with its snapshots, when they share its
// snapshot group) as seen by the caller.
type DriveStorageEntry struct {
	ID, Name string
	// Bytes the drive and its snapshots hold on disk (a snapshot group's
	// exclusive bytes count CoW-shared extents once).
	Bytes int64
	// Readable: the caller's drive read rules cover the drive.
	Readable bool
	// Reclaimable: deleting the drive would free its bytes (unattached and not
	// credential protected).
	Reclaimable bool
}
