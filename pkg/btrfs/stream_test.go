// SPDX-License-Identifier: Apache-2.0

package btrfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

const testSubvol = "data.export-snap"

var (
	testUUID  = bytes.Repeat([]byte{0xab}, 16)
	otherUUID = bytes.Repeat([]byte{0xcd}, 16)
)

type attr struct {
	typ uint16
	val []byte
}

func u64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }
func u32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// streamBuilder writes send streams as the kernel frames them.
type streamBuilder struct {
	version uint32
	buf     bytes.Buffer
}

func newStream(version uint32) *streamBuilder {
	b := &streamBuilder{version: version}
	b.buf.WriteString(streamMagic)
	b.buf.Write(u32(version))
	return b
}

func (b *streamBuilder) cmd(cmd uint16, attrs ...attr) *streamBuilder {
	var p []byte
	for _, a := range attrs {
		p = binary.LittleEndian.AppendUint16(p, a.typ)
		if !(b.version >= 2 && a.typ == sendAttrData) {
			p = binary.LittleEndian.AppendUint16(p, uint16(len(a.val)))
		}
		p = append(p, a.val...)
	}
	b.buf.Write(u32(uint32(len(p))))
	b.buf.Write(binary.LittleEndian.AppendUint16(nil, cmd))
	b.buf.Write(u32(0)) // crc: checked by btrfs receive, not here
	b.buf.Write(p)
	return b
}

func (b *streamBuilder) subvol(name string, uuid []byte) *streamBuilder {
	return b.cmd(sendCmdSubvol, attr{sendAttrPath, []byte(name)}, attr{sendAttrUUID, uuid}, attr{2, u64(7)})
}

func (b *streamBuilder) write(path string, n int) *streamBuilder {
	return b.cmd(sendCmdWrite, attr{sendAttrPath, []byte(path)}, attr{18, u64(0)}, attr{sendAttrData, make([]byte, n)})
}

func (b *streamBuilder) symlink(path, target string) *streamBuilder {
	return b.cmd(sendCmdSymlink, attr{sendAttrPath, []byte(path)}, attr{3, u64(300)}, attr{sendAttrPathLink, []byte(target)})
}

func (b *streamBuilder) rename(from, to string) *streamBuilder {
	return b.cmd(sendCmdRename, attr{sendAttrPath, []byte(from)}, attr{sendAttrPathTo, []byte(to)})
}

func (b *streamBuilder) link(path, existing string) *streamBuilder {
	return b.cmd(sendCmdLink, attr{sendAttrPath, []byte(path)}, attr{sendAttrPathLink, []byte(existing)})
}

func (b *streamBuilder) end() *streamBuilder { return b.cmd(sendCmdEnd) }

func (b *streamBuilder) bytes() []byte { return bytes.Clone(b.buf.Bytes()) }

// drain reads the whole stream in small chunks and returns what passed.
func drain(t *testing.T, in []byte, maxBytes uint64) ([]byte, *StreamReader, error) {
	t.Helper()
	sr := NewBoundedStreamReader(bytes.NewReader(in), testSubvol, maxBytes)
	var out bytes.Buffer
	buf := make([]byte, 7)
	for {
		n, err := sr.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			return out.Bytes(), sr, nil
		}
		if err != nil {
			return out.Bytes(), sr, err
		}
	}
}

func TestStreamReaderPassesValidStreams(t *testing.T) {
	for _, v := range []uint32{1, 2} {
		in := newStream(v).
			subvol(testSubvol, testUUID).
			cmd(3, attr{sendAttrPath, []byte("dir/file")}).
			write("dir/file", 4096).
			cmd(sendCmdClone, attr{sendAttrPath, []byte("dir/copy")}, attr{sendAttrCloneUUID, testUUID}, attr{sendAttrCloneCtransid, u64(7)},
				attr{sendAttrClonePath, []byte("dir/file")}, attr{sendAttrCloneLen, u64(4096)}).
			end().bytes()
		out, sr, err := drain(t, in, 8192)
		if err != nil {
			t.Fatalf("v%d: %v", v, err)
		}
		if !bytes.Equal(out, in) {
			t.Fatalf("v%d: stream changed in transit", v)
		}
		if sr.Err() != nil || sr.Materialized() != 8192 {
			t.Fatalf("v%d: Err = %v, materialized = %d", v, sr.Err(), sr.Materialized())
		}
	}
}

func TestStreamReaderUnlimited(t *testing.T) {
	in := newStream(2).subvol(testSubvol, testUUID).write("f", 1<<17).end().bytes()
	if _, _, err := drain(t, in, 0); err != nil {
		t.Fatal(err)
	}
}

func TestStreamReaderLimits(t *testing.T) {
	encoded := func(unencoded uint64) attr { return attr{sendAttrUnencodedLen, u64(unencoded)} }
	tests := map[string]*streamBuilder{
		"write": newStream(1).subvol(testSubvol, testUUID).
			write("f", 600).write("f", 600),
		"encoded write bomb": newStream(2).subvol(testSubvol, testUUID).
			cmd(sendCmdEncodedWrite, attr{sendAttrPath, []byte("f")}, attr{sendAttrUnencodedFileLen, u64(4096)},
				encoded(1<<40), attr{sendAttrData, make([]byte, 16)}),
		"fallocate": newStream(2).subvol(testSubvol, testUUID).
			cmd(sendCmdFallocate, attr{sendAttrPath, []byte("f")}, attr{sendAttrFallocateMode, u32(0)},
				attr{18, u64(0)}, attr{sendAttrSize, u64(1 << 30)}),
		"self clone": newStream(1).subvol(testSubvol, testUUID).
			cmd(sendCmdClone, attr{sendAttrPath, []byte("g")}, attr{sendAttrCloneUUID, testUUID}, attr{sendAttrCloneCtransid, u64(7)},
				attr{sendAttrClonePath, []byte("f")}, attr{sendAttrCloneLen, u64(1 << 30)}),
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			// A trailing write after the oversized command proves the
			// rejection comes mid-stream, before EOF.
			in := b.write("f", 10).end().bytes()
			out, sr, err := drain(t, in, 1000)
			if !errors.Is(err, ErrStreamTooLarge) || !errors.Is(sr.Err(), ErrStreamRejected) {
				t.Fatalf("err = %v, Err = %v; want too large", err, sr.Err())
			}
			if len(out) >= len(in) {
				t.Fatalf("passed %d of %d bytes; want a mid-stream stop", len(out), len(in))
			}
		})
	}
}

func TestStreamReaderPunchHoleNotCounted(t *testing.T) {
	in := newStream(2).subvol(testSubvol, testUUID).
		cmd(sendCmdFallocate, attr{sendAttrPath, []byte("f")}, attr{sendAttrFallocateMode, u32(fallocPunchHole | 1)},
			attr{18, u64(0)}, attr{sendAttrSize, u64(1 << 30)}).
		end().bytes()
	if _, _, err := drain(t, in, 1000); err != nil {
		t.Fatal(err)
	}
}

func TestStreamReaderRawLimit(t *testing.T) {
	b := newStream(1).subvol(testSubvol, testUUID)
	big := strings.Repeat("x", 60000)
	// Metadata only: xattrs materialise no file data but grow the stream.
	for b.buf.Len() < rawOverheadMin+4096 {
		b.cmd(13, attr{sendAttrPath, []byte("f")}, attr{14, []byte(big)})
	}
	_, _, err := drain(t, b.end().bytes(), 1)
	if !errors.Is(err, ErrStreamTooLarge) {
		t.Fatalf("err = %v; want too large", err)
	}
}

func TestStreamReaderRejects(t *testing.T) {
	valid := func() *streamBuilder { return newStream(1).subvol(testSubvol, testUUID) }
	header := newStream(1).bytes()
	tests := map[string][]byte{
		"bad magic":            append([]byte("btrfs-strean\x00"), u32(1)...),
		"version 0":            newStream(0).subvol(testSubvol, testUUID).end().bytes(),
		"version 3":            newStream(3).subvol(testSubvol, testUUID).end().bytes(),
		"empty":                nil,
		"short header":         header[:5],
		"no commands":          header,
		"truncated cmd hdr":    append(header, 1, 2, 3),
		"truncated payload":    valid().bytes()[:len(valid().bytes())-3],
		"no END":               valid().write("f", 10).bytes(),
		"data after END":       valid().end().subvol(testSubvol, testUUID).end().bytes(),
		"second stream":        append(valid().end().bytes(), header...),
		"snapshot":             newStream(1).cmd(sendCmdSnapshot, attr{sendAttrPath, []byte(testSubvol)}, attr{sendAttrUUID, testUUID}).end().bytes(),
		"snapshot later":       valid().cmd(sendCmdSnapshot, attr{sendAttrPath, []byte(testSubvol)}).end().bytes(),
		"foreign clone":        valid().cmd(sendCmdClone, attr{sendAttrPath, []byte("f")}, attr{sendAttrCloneUUID, otherUUID}, attr{sendAttrClonePath, []byte("f")}, attr{sendAttrCloneLen, u64(1)}).end().bytes(),
		"clone no uuid":        valid().cmd(sendCmdClone, attr{sendAttrPath, []byte("f")}, attr{sendAttrClonePath, []byte("f")}, attr{sendAttrCloneLen, u64(1)}).end().bytes(),
		"two subvols":          valid().subvol(testSubvol, testUUID).end().bytes(),
		"wrong name":           newStream(1).subvol("root.export-snap", testUUID).end().bytes(),
		"traversal name":       newStream(1).subvol("../"+testSubvol, testUUID).end().bytes(),
		"empty name":           newStream(1).subvol("", testUUID).end().bytes(),
		"zero uuid":            newStream(1).subvol(testSubvol, make([]byte, 16)).end().bytes(),
		"cmd before subvol":    newStream(1).write("f", 1).subvol(testSubvol, testUUID).end().bytes(),
		"absolute path":        valid().write("/etc/passwd", 1).end().bytes(),
		"dotdot path":          valid().write("a/../../x", 1).end().bytes(),
		"dotdot rename":        valid().cmd(9, attr{sendAttrPath, []byte("a")}, attr{sendAttrPathTo, []byte("../a")}).end().bytes(),
		"v2 cmd in v1":         valid().cmd(sendCmdFallocate, attr{sendAttrFallocateMode, u32(0)}, attr{sendAttrSize, u64(1)}).end().bytes(),
		"unknown cmd":          newStream(2).subvol(testSubvol, testUUID).cmd(99).end().bytes(),
		"update extent":        valid().cmd(sendCmdUpdateExtent, attr{sendAttrPath, []byte("f")}).end().bytes(),
		"clone other ctransid": valid().cmd(sendCmdClone, attr{sendAttrPath, []byte("g")}, attr{sendAttrCloneUUID, testUUID}, attr{sendAttrCloneCtransid, u64(8)}, attr{sendAttrClonePath, []byte("f")}, attr{sendAttrCloneLen, u64(1)}).end().bytes(),
		"clone no ctransid":    valid().cmd(sendCmdClone, attr{sendAttrPath, []byte("g")}, attr{sendAttrCloneUUID, testUUID}, attr{sendAttrClonePath, []byte("f")}, attr{sendAttrCloneLen, u64(1)}).end().bytes(),
		"subvol no ctransid":   newStream(1).cmd(sendCmdSubvol, attr{sendAttrPath, []byte(testSubvol)}, attr{sendAttrUUID, testUUID}).end().bytes(),
		"link dotdot target":   valid().link("f", "../other/f").end().bytes(),
		"link absolute target": valid().link("f", "/etc/shadow").end().bytes(),
		"link no target":       valid().cmd(sendCmdLink, attr{sendAttrPath, []byte("f")}).end().bytes(),
		"duplicate attribute":  valid().cmd(3, attr{sendAttrPath, []byte("f")}, attr{sendAttrPath, []byte("g")}).end().bytes(),
		"duplicate data v1":    newStream(1).subvol(testSubvol, testUUID).cmd(sendCmdWrite, attr{sendAttrPath, []byte("f")}, attr{sendAttrData, nil}, attr{sendAttrData, []byte{1}}).end().bytes(),
		"encoded no len":       newStream(2).subvol(testSubvol, testUUID).cmd(sendCmdEncodedWrite, attr{sendAttrPath, []byte("f")}, attr{sendAttrData, []byte{1}}).end().bytes(),
	}
	// A SUBVOL whose PATH attribute claims more bytes than the command has.
	trunc := newStream(1).bytes()
	p := binary.LittleEndian.AppendUint16(nil, sendAttrPath)
	p = binary.LittleEndian.AppendUint16(p, 200)
	p = append(p, "short"...)
	trunc = append(trunc, u32(uint32(len(p)))...)
	trunc = append(trunc, binary.LittleEndian.AppendUint16(nil, sendCmdSubvol)...)
	trunc = append(trunc, u32(0)...)
	tests["truncated attr"] = append(trunc, p...)
	// A command claiming an absurd length.
	huge := newStream(1).bytes()
	huge = append(huge, u32(1<<31)...)
	huge = append(huge, 1, 0, 0, 0, 0, 0)
	tests["huge command"] = huge

	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			out, sr, err := drain(t, in, 0)
			if !errors.Is(err, ErrStreamRejected) || !errors.Is(sr.Err(), ErrStreamRejected) {
				t.Fatalf("err = %v, Err = %v; want rejected", err, sr.Err())
			}
			// A stream that just stops passes every byte, then fails.
			if bytes.Equal(out, in) && len(in) > 0 && name != "no END" && name != "no commands" {
				t.Fatal("whole stream passed through")
			}
			// The error is sticky.
			if _, err2 := sr.Read(make([]byte, 1)); !errors.Is(err2, ErrStreamRejected) {
				t.Fatalf("second Read = %v", err2)
			}
		})
	}
}

func TestStreamReaderInvalidExpectedName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b"} {
		in := newStream(1).subvol(name, testUUID).end().bytes()
		sr := NewBoundedStreamReader(bytes.NewReader(in), name, 0)
		if _, err := io.ReadAll(sr); !errors.Is(err, ErrStreamRejected) {
			t.Fatalf("%q: err = %v", name, err)
		}
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestStreamReaderPassesReadErrors(t *testing.T) {
	boom := errors.New("boom")
	sr := NewBoundedStreamReader(errReader{boom}, testSubvol, 0)
	if _, err := io.ReadAll(sr); !errors.Is(err, boom) || sr.Err() != nil {
		t.Fatalf("err = %v, Err = %v", err, sr.Err())
	}
}

// btrfs receive runs without a chroot, so a symlink the stream creates must
// never be followed: not as a directory on the way, not as a command's target.
func TestStreamReaderSymlinks(t *testing.T) {
	base := func() *streamBuilder {
		return newStream(1).subvol(testSubvol, testUUID).symlink("esc", "/etc")
	}
	reject := map[string]*streamBuilder{
		"through symlink":           base().write("esc/passwd", 1),
		"through symlink dot":       base().write("./esc/pwned", 1),
		"through symlink slashes":   base().write("esc//pwned", 1),
		"through symlink deep":      base().cmd(sendCmdMkdir, attr{sendAttrPath, []byte("esc/a/b")}),
		"write to symlink":          base().write("esc", 1),
		"write to symlink dot":      base().write("./esc", 1),
		"truncate symlink":          base().cmd(sendCmdTruncate, attr{sendAttrPath, []byte("esc")}, attr{sendAttrSize, u64(0)}),
		"chmod symlink":             base().cmd(sendCmdChmod, attr{sendAttrPath, []byte("esc")}, attr{5, u64(0o777)}),
		"clone onto symlink":        base().cmd(sendCmdClone, attr{sendAttrPath, []byte("esc")}, attr{sendAttrCloneUUID, testUUID}, attr{sendAttrCloneCtransid, u64(7)}, attr{sendAttrClonePath, []byte("f")}, attr{sendAttrCloneLen, u64(1)}),
		"clone from symlink":        base().cmd(sendCmdClone, attr{sendAttrPath, []byte("f")}, attr{sendAttrCloneUUID, testUUID}, attr{sendAttrCloneCtransid, u64(7)}, attr{sendAttrClonePath, []byte("esc")}, attr{sendAttrCloneLen, u64(1)}),
		"rename into symlink":       base().rename("f", "esc/f"),
		"rename from symlink dir":   base().rename("esc/shadow", "f"),
		"link through symlink":      base().link("f", "esc/shadow"),
		"renamed symlink":           base().rename("esc", "o1").write("o1/passwd", 1),
		"symlink in renamed dir":    newStream(1).subvol(testSubvol, testUUID).cmd(sendCmdMkdir, attr{sendAttrPath, []byte("d")}).symlink("d/esc", "/etc").rename("d", "e").write("e/esc/passwd", 1),
		"symlink in renamed dir 2":  newStream(1).subvol(testSubvol, testUUID).cmd(sendCmdMkdir, attr{sendAttrPath, []byte("d")}).symlink("d/esc", "/etc").rename("d", "e").write("e/esc", 1),
		"hardlinked symlink":        base().link("l", "esc").write("l/passwd", 1),
		"hardlink survives unlink":  base().link("l", "esc").cmd(sendCmdUnlink, attr{sendAttrPath, []byte("esc")}).write("l", 1),
		"symlink over symlink path": base().symlink("esc/x", "y"),
	}
	// A trailing "/" or "/." makes even lchown, lsetxattr, lremovexattr and
	// utimensat(AT_SYMLINK_NOFOLLOW) follow the symlink.
	for _, p := range []string{"esc/", "esc/.", "esc/./", "./esc/"} {
		reject["chown "+p] = base().cmd(19, attr{sendAttrPath, []byte(p)}, attr{6, u64(0)}, attr{7, u64(0)})
		reject["set_xattr "+p] = base().cmd(13, attr{sendAttrPath, []byte(p)}, attr{13, []byte("user.a")}, attr{14, []byte("b")})
		reject["remove_xattr "+p] = base().cmd(14, attr{sendAttrPath, []byte(p)}, attr{13, []byte("user.a")})
		reject["utimes "+p] = base().cmd(20, attr{sendAttrPath, []byte(p)})
	}
	for name, b := range reject {
		t.Run(name, func(t *testing.T) {
			if _, _, err := drain(t, b.end().bytes(), 0); !errors.Is(err, ErrStreamRejected) {
				t.Fatalf("err = %v; want rejected", err)
			}
		})
	}

	accept := map[string]*streamBuilder{
		// Symlink targets are free-form and never resolved here.
		"relative target": newStream(1).subvol(testSubvol, testUUID).symlink("l", "../../x/y"),
		// Metadata on the link itself does not follow it.
		"chown utimes xattr": base().cmd(19, attr{sendAttrPath, []byte("esc")}, attr{6, u64(0)}, attr{7, u64(0)}).
			cmd(20, attr{sendAttrPath, []byte("esc")}).
			cmd(13, attr{sendAttrPath, []byte("esc")}, attr{13, []byte("user.a")}, attr{14, []byte("b")}),
		"unlinked then reused": base().cmd(sendCmdUnlink, attr{sendAttrPath, []byte("esc")}).
			cmd(sendCmdMkdir, attr{sendAttrPath, []byte("esc")}).write("esc/f", 1),
		"renamed away":       base().rename("esc", "o1").cmd(sendCmdMkdir, attr{sendAttrPath, []byte("esc")}).write("esc/f", 1),
		"replaced by rename": base().cmd(sendCmdMkdir, attr{sendAttrPath, []byte("d")}).rename("d", "esc").write("esc/f", 1),
		"similar prefix":     base().cmd(sendCmdMkdir, attr{sendAttrPath, []byte("escape")}).write("escape/f", 1),
		"dir trailing slash": base().cmd(sendCmdMkdir, attr{sendAttrPath, []byte("d")}).
			cmd(19, attr{sendAttrPath, []byte("d/")}, attr{6, u64(0)}, attr{7, u64(0)}).
			cmd(20, attr{sendAttrPath, []byte("d/.")}),
		"root metadata": base().cmd(20, attr{sendAttrPath, []byte("")}).cmd(18, attr{sendAttrPath, []byte(".")}, attr{5, u64(0o755)}),
	}
	for name, b := range accept {
		t.Run(name, func(t *testing.T) {
			if _, _, err := drain(t, b.end().bytes(), 0); err != nil {
				t.Fatal(err)
			}
		})
	}
}
