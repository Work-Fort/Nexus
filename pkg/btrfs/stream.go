// SPDX-License-Identifier: Apache-2.0

package btrfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrStreamRejected is returned by a StreamReader for a send stream that is
// malformed, uses commands it does not allow, or names an unexpected
// subvolume.
var ErrStreamRejected = errors.New("btrfs: send stream rejected")

// ErrStreamTooLarge is returned by a StreamReader for a send stream that
// would materialise more bytes than its limit. It wraps ErrStreamRejected.
var ErrStreamTooLarge = fmt.Errorf("%w: exceeds size limit", ErrStreamRejected)

// Send stream framing (btrfs send stream format, versions 1 and 2).
const (
	streamMagic     = "btrfs-stream\x00"
	streamHeaderLen = len(streamMagic) + 4 // magic + version u32
	cmdHeaderLen    = 10                   // len u32, cmd u16, crc32c u32

	// maxCmdLen bounds one command's payload. The kernel emits at most
	// 64 KiB (v1) or 16 KiB + 128 KiB (v2); anything far larger is not a
	// stream the kernel wrote.
	maxCmdLen = 1 << 20

	// rawOverheadMin is the raw stream allowance beyond the byte limit for
	// metadata commands (names, xattrs, attributes); see rawLimit.
	rawOverheadMin = 64 << 20
)

// Send commands.
const (
	sendCmdSubvol       = 1
	sendCmdSnapshot     = 2
	sendCmdWrite        = 15
	sendCmdClone        = 16
	sendCmdEnd          = 21
	sendCmdUpdateExtent = 22
	sendCmdMaxV1        = 22
	sendCmdFallocate    = 23
	sendCmdFileattr     = 24
	sendCmdEncodedWrite = 25
	sendCmdMaxV2        = 25
)

// Send attributes.
const (
	sendAttrUUID             = 1
	sendAttrSize             = 4
	sendAttrPath             = 15
	sendAttrPathTo           = 16
	sendAttrData             = 19
	sendAttrCloneUUID        = 20
	sendAttrClonePath        = 22
	sendAttrCloneLen         = 24
	sendAttrFallocateMode    = 25
	sendAttrUnencodedFileLen = 27
	sendAttrUnencodedLen     = 28
)

// fallocPunchHole is FALLOC_FL_PUNCH_HOLE: it frees space rather than
// allocating it.
const fallocPunchHole = 0x02

// StreamReader validates a btrfs send stream while passing it through
// unchanged. It reads one whole command at a time and hands its bytes on only
// after the command passed validation, so a rejected command never reaches
// btrfs receive. CRCs are left to btrfs receive.
//
// A StreamReader accepts exactly one full (non-incremental) send of one
// subvolume:
//   - versions 1 and 2 only;
//   - the first command is SUBVOL, naming the expected subvolume, and no
//     other SUBVOL follows;
//   - no SNAPSHOT (incremental receive onto an existing subvolume);
//   - CLONE only from the stream's own subvolume, never another one on the
//     receiving filesystem;
//   - no absolute or ".." paths;
//   - nothing after END, and END before the stream ends.
//
// With a non-zero byte limit it also counts the bytes the stream materialises
// (WRITE data, ENCODED_WRITE unencoded lengths, allocating FALLOCATE and
// CLONE lengths) and fails as soon as they exceed the limit. The raw stream
// is bounded too, to 1.5 × the limit plus 64 MiB, so metadata-only commands
// cannot grow it without bound.
type StreamReader struct {
	r        io.Reader
	expected string
	maxBytes uint64
	rawLimit uint64

	version      uint32
	started      bool
	ended        bool
	subvolUUID   []byte
	raw          uint64
	materialized uint64

	pending []byte
	err     error // sticky; io.EOF once the stream ended cleanly
	reject  error // the validation failure, if any
}

// NewBoundedStreamReader returns a StreamReader for a send stream of the
// subvolume expectedSubvol, limited to maxBytes materialised bytes
// (0 = unlimited).
func NewBoundedStreamReader(r io.Reader, expectedSubvol string, maxBytes uint64) *StreamReader {
	s := &StreamReader{r: r, expected: expectedSubvol, maxBytes: maxBytes}
	if maxBytes > 0 {
		s.rawLimit = satAdd(satAdd(maxBytes, maxBytes/2), rawOverheadMin)
	}
	if expectedSubvol == "" || expectedSubvol == "." || expectedSubvol == ".." ||
		strings.ContainsAny(expectedSubvol, "/\x00") {
		s.fail(s.rejectf("invalid expected subvolume name %q", expectedSubvol))
	}
	return s
}

// Err returns the validation failure that stopped the stream, or nil. It does
// not report errors of the underlying reader.
func (s *StreamReader) Err() error { return s.reject }

// Materialized returns the bytes counted against the limit so far.
func (s *StreamReader) Materialized() uint64 { return s.materialized }

// Read implements io.Reader.
func (s *StreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(s.pending) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if err := s.next(); err != nil {
			s.err = err
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *StreamReader) fail(err error) {
	if s.reject == nil && errors.Is(err, ErrStreamRejected) {
		s.reject = err
	}
	if s.err == nil {
		s.err = err
	}
}

func (s *StreamReader) rejectf(format string, args ...any) error {
	err := fmt.Errorf("%w: "+format, append([]any{ErrStreamRejected}, args...)...)
	if s.reject == nil {
		s.reject = err
	}
	return err
}

func (s *StreamReader) tooLarge(what string) error {
	err := fmt.Errorf("%w: %s over %d bytes", ErrStreamTooLarge, what, s.maxBytes)
	if s.reject == nil {
		s.reject = err
	}
	return err
}

// readFull reads exactly len(buf) bytes; running out is a truncated stream.
func (s *StreamReader) readFull(buf []byte, what string) error {
	if _, err := io.ReadFull(s.r, buf); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return s.rejectf("truncated %s", what)
		}
		return err
	}
	return nil
}

// next reads, validates and queues the next unit of the stream.
func (s *StreamReader) next() error {
	if !s.started {
		hdr := make([]byte, streamHeaderLen)
		if err := s.readFull(hdr, "stream header"); err != nil {
			return err
		}
		if string(hdr[:len(streamMagic)]) != streamMagic {
			return s.rejectf("bad magic")
		}
		s.version = binary.LittleEndian.Uint32(hdr[len(streamMagic):])
		if s.version != 1 && s.version != 2 {
			return s.rejectf("unsupported stream version %d", s.version)
		}
		s.started = true
		s.raw = uint64(len(hdr))
		s.pending = hdr
		return nil
	}

	if s.ended {
		// btrfs receive would read a following stream; allow none.
		var b [1]byte
		n, err := io.ReadFull(s.r, b[:])
		if n > 0 {
			return s.rejectf("data after END")
		}
		if errors.Is(err, io.EOF) {
			return io.EOF
		}
		return err
	}

	var hdr [cmdHeaderLen]byte
	n, err := io.ReadFull(s.r, hdr[:])
	if n == 0 && errors.Is(err, io.EOF) {
		return s.rejectf("stream ends without END")
	}
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return s.rejectf("truncated command header")
		}
		return err
	}
	cmdLen := binary.LittleEndian.Uint32(hdr[0:4])
	cmd := binary.LittleEndian.Uint16(hdr[4:6])
	if cmdLen > maxCmdLen {
		return s.rejectf("command %d is %d bytes long", cmd, cmdLen)
	}
	s.raw += uint64(cmdHeaderLen) + uint64(cmdLen)
	if s.rawLimit > 0 && s.raw > s.rawLimit {
		return s.tooLarge("raw stream")
	}

	buf := make([]byte, cmdHeaderLen+int(cmdLen))
	copy(buf, hdr[:])
	if err := s.readFull(buf[cmdHeaderLen:], "command"); err != nil {
		return err
	}
	attrs, err := s.parseAttrs(buf[cmdHeaderLen:])
	if err != nil {
		return err
	}
	if err := s.check(cmd, attrs); err != nil {
		return err
	}
	s.pending = buf
	return nil
}

// parseAttrs splits a command payload into its attributes (last one wins).
func (s *StreamReader) parseAttrs(p []byte) (map[uint16][]byte, error) {
	attrs := make(map[uint16][]byte)
	for len(p) > 0 {
		if len(p) < 2 {
			return nil, s.rejectf("truncated attribute header")
		}
		typ := binary.LittleEndian.Uint16(p[0:2])
		// From version 2 the DATA attribute has no length: it runs to the
		// end of the command.
		if s.version >= 2 && typ == sendAttrData {
			attrs[typ] = p[2:]
			break
		}
		if len(p) < 4 {
			return nil, s.rejectf("truncated attribute header")
		}
		l := int(binary.LittleEndian.Uint16(p[2:4]))
		if len(p)-4 < l {
			return nil, s.rejectf("truncated attribute %d", typ)
		}
		attrs[typ] = p[4 : 4+l]
		p = p[4+l:]
	}
	return attrs, nil
}

func (s *StreamReader) check(cmd uint16, attrs map[uint16][]byte) error {
	if s.subvolUUID == nil && cmd != sendCmdSubvol {
		if cmd == sendCmdSnapshot {
			return s.rejectf("SNAPSHOT (incremental) streams are not accepted")
		}
		return s.rejectf("command %d before SUBVOL", cmd)
	}
	for _, a := range []uint16{sendAttrPath, sendAttrPathTo, sendAttrClonePath} {
		if v, ok := attrs[a]; ok {
			if err := s.checkPath(string(v)); err != nil {
				return err
			}
		}
	}

	switch {
	case cmd == 0, cmd > sendCmdMaxV2, s.version < 2 && cmd > sendCmdMaxV1:
		return s.rejectf("unknown command %d for stream version %d", cmd, s.version)
	}

	switch cmd {
	case sendCmdSubvol:
		if s.subvolUUID != nil {
			return s.rejectf("more than one SUBVOL")
		}
		if name := string(attrs[sendAttrPath]); name != s.expected {
			return s.rejectf("subvolume %q, want %q", name, s.expected)
		}
		uuid := attrs[sendAttrUUID]
		if len(uuid) != 16 || bytes.Equal(uuid, make([]byte, 16)) {
			return s.rejectf("SUBVOL without a UUID")
		}
		s.subvolUUID = bytes.Clone(uuid)
	case sendCmdSnapshot:
		return s.rejectf("SNAPSHOT (incremental) streams are not accepted")
	case sendCmdClone:
		// A full send clones only from its own subvolume (reflinked files).
		// btrfs receive resolves any other UUID to a subvolume already on
		// the receiving filesystem, which an import must never read.
		if !bytes.Equal(attrs[sendAttrCloneUUID], s.subvolUUID) {
			return s.rejectf("CLONE from another subvolume")
		}
		n, err := s.u64(attrs, sendAttrCloneLen, "CLONE")
		if err != nil {
			return err
		}
		return s.count(n)
	case sendCmdWrite:
		return s.count(uint64(len(attrs[sendAttrData])))
	case sendCmdEncodedWrite:
		n := uint64(len(attrs[sendAttrData]))
		for _, a := range []uint16{sendAttrUnencodedLen, sendAttrUnencodedFileLen} {
			v, err := s.u64(attrs, a, "ENCODED_WRITE")
			if err != nil {
				return err
			}
			n = max(n, v)
		}
		return s.count(n)
	case sendCmdFallocate:
		mode := attrs[sendAttrFallocateMode]
		if len(mode) != 4 {
			return s.rejectf("FALLOCATE without a mode")
		}
		if binary.LittleEndian.Uint32(mode)&fallocPunchHole != 0 {
			return nil
		}
		n, err := s.u64(attrs, sendAttrSize, "FALLOCATE")
		if err != nil {
			return err
		}
		return s.count(n)
	case sendCmdUpdateExtent:
		// Only --no-data sends emit it; they carry no file contents.
		return s.rejectf("UPDATE_EXTENT (no-data) streams are not accepted")
	case sendCmdEnd:
		s.ended = true
	}
	return nil
}

func (s *StreamReader) checkPath(p string) error {
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return s.rejectf("invalid path %q", p)
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return s.rejectf("invalid path %q", p)
		}
	}
	return nil
}

func (s *StreamReader) u64(attrs map[uint16][]byte, a uint16, cmd string) (uint64, error) {
	v := attrs[a]
	if len(v) != 8 {
		return 0, s.rejectf("%s without attribute %d", cmd, a)
	}
	return binary.LittleEndian.Uint64(v), nil
}

func (s *StreamReader) count(n uint64) error {
	s.materialized = satAdd(s.materialized, n)
	if s.maxBytes > 0 && s.materialized > s.maxBytes {
		return s.tooLarge("materialised data")
	}
	return nil
}

func satAdd(a, b uint64) uint64 {
	if a+b < a {
		return ^uint64(0)
	}
	return a + b
}
