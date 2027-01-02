// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

// What the files of a BlobStore belong to.
const (
	BlobBundles = "bundle" // the owner is a bundle's name
	BlobResults = "result" // the owner is a job's ID
)

var (
	// ErrBlobTooLarge: the content is larger than the writer allows.
	ErrBlobTooLarge = errors.New("the content is over its size limit")
	// ErrBlobConflict: the path already has other content.
	ErrBlobConflict = errors.New("the path is already stored with other content")
)

// Blob is content in the database.
type Blob struct {
	ID     string // "" for empty content, of which nothing is stored
	Size   int64
	SHA256 string
}

// BlobFile is an entry of an owner's tree: a file with its content, or a name alone.
type BlobFile struct {
	Path     string // relative and clean; "." is the tree itself
	Kind     string // OutputFile, OutputDir, OutputLink or OutputOther
	Mode     uint32 // the permission bits
	Blob     Blob   // of a file
	Modified time.Time
}

// InDir reports whether path is dir or in it; "." has everything.
func InDir(path, dir string) bool {
	return dir == "." || path == dir || strings.HasPrefix(path, dir+"/")
}

// BlobStore keeps files in the database. Content is written first, in pieces that are each a
// short transaction, and belongs to nobody until PutBlobFiles names it; so no reader ever sees
// half a file, and a large one does not hold up the daemon's other writes.
type BlobStore interface {
	// WriteBlob stores what r gives, at most max bytes (else ErrBlobTooLarge). When it fails
	// nothing of it stays.
	WriteBlob(ctx context.Context, r io.Reader, max int64) (Blob, error)
	// ReadBlob returns n bytes of the content from off on, fewer when it ends before.
	ReadBlob(ctx context.Context, id string, off, n int64) ([]byte, error)
	// DropBlobs deletes contents that no file names; others stay.
	DropBlobs(ctx context.Context, ids ...string) error
	// DropUnnamedBlobs deletes every content that no file names: what a stop of the daemon
	// left. Call it before anything is written.
	DropUnnamedBlobs(ctx context.Context) error

	// ReplaceBlobFiles makes files the whole tree of the owner, all or none.
	ReplaceBlobFiles(ctx context.Context, space, owner string, files []BlobFile) error
	// PutBlobFile adds a file to the owner's tree, which it makes if there is none, or
	// replaces the one at its path.
	PutBlobFile(ctx context.Context, space, owner string, file BlobFile) error
	// AddBlobFiles adds files to the owner's tree, all or none. A path that is already there
	// with the same content is left as it is; with another one it is ErrBlobConflict.
	AddBlobFiles(ctx context.Context, space, owner string, files []BlobFile) error
	// BlobFiles lists the owner's tree by path; ErrNotFound when there is none.
	BlobFiles(ctx context.Context, space, owner string) ([]BlobFile, error)
	// BlobOwners lists the owners that have a tree, by name.
	BlobOwners(ctx context.Context, space string) ([]string, error)
	// RemoveBlobFiles removes dir ("." for the whole tree) with what is in it, and says
	// whether there was anything.
	RemoveBlobFiles(ctx context.Context, space, owner, dir string) (bool, error)
}
