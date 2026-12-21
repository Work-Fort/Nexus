// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// The receiving host takes a forwarded request as this host's own, and may be
// too old to know vm:privileged at all. So whether a request creates a VM that
// needs it is decided here, from what the request says.

// createsVM is how a request creates a VM, or replaces what runs in one.
type createsVM int

const (
	createsNone        createsVM = iota
	createsFromBody              // the body has the VM's settings
	createsFromArchive           // the body is an export archive
	createsFromVM                // the VM in the path has the settings
)

// maxManifestBytes bounds the manifest of a forwarded archive.
const maxManifestBytes = 16 << 20

// vmSettings decides whether a VM needs vm:privileged. The names are those of a
// create request, a VM record and an archive's manifest alike, but only a create
// request has a template.
type vmSettings struct {
	Runtime          string `json:"runtime"`
	Init             bool   `json:"init"`
	NestedContainers bool   `json:"nested_containers"`
	Template         string `json:"template"`
}

// needsPrivileged takes a VM without a runtime for one on runc: the other
// host's default is not known here.
func (s vmSettings) needsPrivileged() bool {
	return domain.NeedsPrivileged(s.Runtime, domain.WantsInit(s.Init, s.Template), s.NestedContainers)
}

func needsPrivilegedRefusal(remote bool) *Refusal {
	detail := "init mode (which a template turns on) without a Kata runtime, and nested_containers, need the " + auth.CapVMPrivileged + " permission for that VM"
	if remote {
		detail += "; without it for every VM, this request must be sent to the host it is for, and name the runtime"
	}
	return forbidden(detail)
}

// checkNewVM refuses a request that creates a VM which needs vm:privileged, for
// a caller who does not have it for every VM.
func checkNewVM(r *http.Request, creates createsVM) *Refusal {
	var settings []vmSettings
	var err error
	switch creates {
	case createsFromBody:
		settings, err = createSettings(r)
	case createsFromArchive:
		settings, err = archiveSettings(r)
	default:
		return nil
	}
	if err != nil {
		return &Refusal{Status: http.StatusBadRequest, Title: "invalid VM", Detail: err.Error()}
	}
	for _, s := range settings {
		if s.needsPrivileged() {
			return needsPrivilegedRefusal(true)
		}
	}
	return nil
}

// createSettings reads a create request. The peer decodes the same bytes in the
// same way.
func createSettings(r *http.Request) ([]vmSettings, error) {
	raw, err := readBody(r)
	if err != nil {
		return nil, err
	}
	var s vmSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("body must be a JSON object that describes a VM: %w", err)
	}
	setBody(r, raw)
	return []vmSettings{s}, nil
}

// archiveSettings reads every manifest in an export archive: the importing host
// uses the last one. The archive is kept in a temporary file meanwhile, so
// nothing is forwarded before all of it was read.
func archiveSettings(r *http.Request) (settings []vmSettings, err error) {
	f, err := os.CreateTemp("", "nexus-import-*")
	if err != nil {
		return nil, err
	}
	// The open file stays usable, and is gone once it is closed.
	_ = os.Remove(f.Name())
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	size, err := io.Copy(f, r.Body)
	if err != nil {
		return nil, err
	}
	// The decoder reads ahead on its own goroutines, so it gets a reader with
	// its own offset: it must never move the file's, which the forwarded body
	// is read from.
	zr, err := zstd.NewReader(io.NewSectionReader(f, 0, size))
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	// Stop the decoder's goroutines before the file is handed on.
	defer zr.Close()
	for tr := tar.NewReader(zr); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		if hdr.Name != "manifest.json" {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read manifest: %w", err)
		}
		if len(raw) > maxManifestBytes {
			return nil, errors.New("the archive's manifest is too large")
		}
		var m struct {
			VM vmSettings `json:"vm"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("parse manifest: %w", err)
		}
		settings = append(settings, m.VM)
	}
	r.Body = sectionBody{io.NewSectionReader(f, 0, size), f}
	r.ContentLength = size
	r.TransferEncoding = nil
	return settings, nil
}

// sectionBody is a body read from the start of a file at its own offset, that
// closes the file.
type sectionBody struct {
	io.Reader
	f *os.File
}

func (b sectionBody) Close() error { return b.f.Close() }
