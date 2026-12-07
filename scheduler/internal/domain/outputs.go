package domain

import (
	"context"
	"errors"
	"time"
)

// The refusals of the job output feature (outputs.serve). The text of each is safe to show.
var (
	// ErrOutputsDisabled: the switch outputs.serve is off.
	ErrOutputsDisabled = errors.New("job outputs are disabled by config (outputs.serve)")
	// ErrOutputPath: the path leaves the job's results directory, goes through a symbolic
	// link, or does not name a regular file or a directory.
	ErrOutputPath = errors.New("path refused: it must name a regular file or directory inside the job's results directory, without symbolic links")
	// ErrOutputBinary: the file is not text; ask for the raw bytes to read it anyway.
	ErrOutputBinary = errors.New("the file is not text; ask for the raw bytes")
	// ErrOutputQuery: a bad argument of a read.
	ErrOutputQuery = errors.New("bad output query")
	// ErrEngineNotRunning: the job is not the one whose engine runs now.
	ErrEngineNotRunning = errors.New("the job's engine is not running")
	// ErrTooManyFollowers: the cap on concurrent followers is reached.
	ErrTooManyFollowers = errors.New("too many followers of output at once; try again later")
)

// Kinds of an entry of a job's results directory.
const (
	OutputFile  = "file"
	OutputDir   = "dir"
	OutputLink  = "link" // a symbolic link: shown, never followed or read
	OutputOther = "other"
)

// OutputEntry is one entry of a directory in a job's results.
type OutputEntry struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Size     int64     `json:"size,omitempty"` // of a file
	Modified time.Time `json:"modified"`
}

// OutputQuery asks for a part of a file. Exactly one of TailLines (the last lines) or
// Offset (from this byte) applies: TailLines wins when it is above 0. MaxBytes is the cap
// of the answer (above 0). Raw skips the check that the file is text. Decompress reads a
// .zst file decompressed (the cap is then on the decompressed bytes).
type OutputQuery struct {
	TailLines  int
	Offset     int64
	MaxBytes   int64
	Raw        bool
	Decompress bool
}

// OutputRead is what a read returned. Size is the file's size when it was read (0 for a
// decompressed read). Offset is where Data starts and Next where the next read goes on.
// Truncated: a cap cut the answer.
type OutputRead struct {
	Data      []byte
	Size      int64
	Offset    int64
	Next      int64
	Truncated bool
}

// OutputStore reads a job's results directory, and nothing else; it never writes. Every
// path is relative to the job's directory, and a path that is not inside it is ErrOutputPath.
type OutputStore interface {
	// List lists the directory rel ("" is the job's directory), by name, at most max
	// entries; truncated says there were more.
	List(ctx context.Context, jobID, rel string, max int) (entries []OutputEntry, truncated bool, err error)
	// Stat says what rel is (a file, a directory), without opening it; a link is refused.
	Stat(ctx context.Context, jobID, rel string) (OutputEntry, error)
	Read(ctx context.Context, jobID, rel string, q OutputQuery) (OutputRead, error)
}
