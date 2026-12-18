// SPDX-License-Identifier: Apache-2.0

package btrfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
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
	rawOverheadMin = 4 << 20
)

// Send commands.
const (
	sendCmdSubvol       = 1
	sendCmdSnapshot     = 2
	sendCmdMkfile       = 3
	sendCmdMkdir        = 4
	sendCmdMknod        = 5
	sendCmdMkfifo       = 6
	sendCmdMksock       = 7
	sendCmdSymlink      = 8
	sendCmdRename       = 9
	sendCmdLink         = 10
	sendCmdUnlink       = 11
	sendCmdRmdir        = 12
	sendCmdWrite        = 15
	sendCmdClone        = 16
	sendCmdTruncate     = 17
	sendCmdChmod        = 18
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
	sendAttrCtransid         = 2
	sendAttrSize             = 4
	sendAttrPath             = 15
	sendAttrPathTo           = 16
	sendAttrPathLink         = 17
	sendAttrData             = 19
	sendAttrCloneUUID        = 20
	sendAttrCloneCtransid    = 21
	sendAttrClonePath        = 22
	sendAttrCloneLen         = 24
	sendAttrFallocateMode    = 25
	sendAttrUnencodedFileLen = 27
	sendAttrUnencodedLen     = 28
)

// followsSymlink lists the commands whose btrfs receive operation follows a
// symlink in the last component of PATH (and, for CLONE, of CLONE_PATH).
var followsSymlink = map[uint16]bool{
	sendCmdWrite: true, sendCmdEncodedWrite: true, sendCmdFallocate: true,
	sendCmdTruncate: true, sendCmdClone: true, sendCmdChmod: true,
	sendCmdFileattr: true, sendCmdMkdir: true, sendCmdMkfile: true,
	sendCmdMknod: true, sendCmdMkfifo: true, sendCmdMksock: true,
	sendCmdSymlink: true, sendCmdRmdir: true,
}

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
//   - CLONE only from the stream's own subvolume (UUID and ctransid), never
//     another one on the receiving filesystem;
//   - no absolute or ".." paths (including LINK targets), no duplicate
//     attributes in a command;
//   - no path through a symlink the stream created, and no command that
//     follows such a symlink, since btrfs receive runs without a chroot and
//     would follow it out of the subvolume;
//   - nothing after END, and END before the stream ends.
//
// With a non-zero byte limit it also counts the bytes the stream materialises
// (WRITE data, ENCODED_WRITE unencoded lengths, allocating FALLOCATE and
// CLONE lengths) and fails as soon as they exceed the limit. The raw stream
// is bounded too, to 1.5 × the limit plus 4 MiB, so metadata-only commands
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
	ctransid     []byte
	symlinks     map[string]struct{} // cleaned paths of symlinks in the subvolume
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
	s := &StreamReader{r: r, expected: expectedSubvol, maxBytes: maxBytes, symlinks: make(map[string]struct{})}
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

// parseAttrs splits a command payload into its attributes. A repeated
// attribute is rejected, so no parser differential with btrfs receive over
// which copy wins is possible.
func (s *StreamReader) parseAttrs(p []byte) (map[uint16][]byte, error) {
	attrs := make(map[uint16][]byte)
	for len(p) > 0 {
		if len(p) < 2 {
			return nil, s.rejectf("truncated attribute header")
		}
		typ := binary.LittleEndian.Uint16(p[0:2])
		// From version 2 the DATA attribute has no length: it runs to the
		// end of the command.
		if _, dup := attrs[typ]; dup {
			return nil, s.rejectf("duplicate attribute %d", typ)
		}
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
	switch {
	case cmd == 0, cmd > sendCmdMaxV2, s.version < 2 && cmd > sendCmdMaxV1:
		return s.rejectf("unknown command %d for stream version %d", cmd, s.version)
	}

	// Path attributes, cleaned. PATH_LINK is a path in the subvolume only
	// for LINK; a SYMLINK's target is free-form.
	pathAttrs := []uint16{sendAttrPath, sendAttrPathTo, sendAttrClonePath}
	if cmd == sendCmdLink {
		if _, ok := attrs[sendAttrPathLink]; !ok {
			return s.rejectf("LINK without PATH_LINK")
		}
		pathAttrs = append(pathAttrs, sendAttrPathLink)
	}
	paths := make(map[uint16]string, len(pathAttrs))
	for _, a := range pathAttrs {
		v, ok := attrs[a]
		if !ok {
			continue
		}
		p, err := s.cleanPath(string(v))
		if err != nil {
			return err
		}
		if cmd != sendCmdSubvol && s.throughSymlink(p) {
			return s.rejectf("path %q goes through a symlink", v)
		}
		// A trailing "/" or "/." forces the kernel to resolve the last
		// component, so even lchown, lsetxattr and utimensat with
		// AT_SYMLINK_NOFOLLOW would follow a symlink there; path.Clean
		// strips both, so check the raw value.
		if cmd != sendCmdSubvol && (strings.HasSuffix(string(v), "/") || strings.HasSuffix(string(v), "/.")) && s.isSymlink(p) {
			return s.rejectf("path %q dereferences symlink %q", v, p)
		}
		paths[a] = p
	}
	if followsSymlink[cmd] {
		for _, a := range []uint16{sendAttrPath, sendAttrClonePath} {
			if p, ok := paths[a]; ok && s.isSymlink(p) {
				return s.rejectf("command %d on symlink %q", cmd, attrs[a])
			}
		}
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
		ctransid := attrs[sendAttrCtransid]
		if len(ctransid) != 8 {
			return s.rejectf("SUBVOL without a ctransid")
		}
		s.subvolUUID = bytes.Clone(uuid)
		s.ctransid = bytes.Clone(ctransid)
	case sendCmdSnapshot:
		return s.rejectf("SNAPSHOT (incremental) streams are not accepted")
	case sendCmdClone:
		// A full send clones only from its own subvolume (reflinked files).
		// btrfs receive treats a clone as one within the new subvolume only
		// when both its UUID and ctransid match the SUBVOL's; otherwise it
		// looks for a subvolume already on the receiving filesystem, which an
		// import must never read.
		if !bytes.Equal(attrs[sendAttrCloneUUID], s.subvolUUID) ||
			!bytes.Equal(attrs[sendAttrCloneCtransid], s.ctransid) {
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
	case sendCmdSymlink:
		p, ok := paths[sendAttrPath]
		if !ok {
			return s.rejectf("SYMLINK without PATH")
		}
		s.symlinks[p] = struct{}{}
	case sendCmdLink:
		p, ok := paths[sendAttrPath]
		if !ok {
			return s.rejectf("LINK without PATH")
		}
		// link(2) does not follow a symlink: the new name is a symlink too.
		if s.isSymlink(paths[sendAttrPathLink]) {
			s.symlinks[p] = struct{}{}
		}
	case sendCmdRename:
		from, ok1 := paths[sendAttrPath]
		to, ok2 := paths[sendAttrPathTo]
		if !ok1 || !ok2 {
			return s.rejectf("RENAME without PATH or PATH_TO")
		}
		s.rename(from, to)
	case sendCmdUnlink:
		delete(s.symlinks, paths[sendAttrPath])
	case sendCmdEnd:
		s.ended = true
	}
	return nil
}

// cleanPath rejects absolute paths, ".." components and NULs, and returns
// the path cleaned ("" and "." are the subvolume root). ".." is rejected
// before cleaning: the kernel resolves "a/.." through a, which may be a
// symlink.
func (s *StreamReader) cleanPath(p string) (string, error) {
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", s.rejectf("invalid path %q", p)
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", s.rejectf("invalid path %q", p)
		}
	}
	return path.Clean(p), nil
}

func (s *StreamReader) isSymlink(p string) bool {
	_, ok := s.symlinks[p]
	return ok
}

// throughSymlink reports whether a directory component of the cleaned path
// p (any component but the last) is a symlink the stream created.
func (s *StreamReader) throughSymlink(p string) bool {
	if len(s.symlinks) == 0 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] == '/' && s.isSymlink(p[:i]) {
			return true
		}
	}
	return false
}

// rename moves symlink tracking from from to to: the renamed entry itself,
// and every symlink below it when it is a directory. Whatever to named
// before is replaced.
func (s *StreamReader) rename(from, to string) {
	if from == to {
		return
	}
	wasLink := s.isSymlink(from)
	delete(s.symlinks, to)
	if wasLink {
		delete(s.symlinks, from)
		s.symlinks[to] = struct{}{}
		return
	}
	prefix := from + "/"
	var moved []string
	for p := range s.symlinks {
		if strings.HasPrefix(p, prefix) {
			moved = append(moved, p)
		}
	}
	for _, p := range moved {
		delete(s.symlinks, p)
		s.symlinks[to+"/"+p[len(prefix):]] = struct{}{}
	}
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
