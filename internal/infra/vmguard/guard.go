// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

const (
	lookupTimeout  = 5 * time.Second
	maxVMBytes     = 16 << 20
	maxBodyBytes   = 1 << 20
	headerFwdBy    = "X-Nexus-Forwarded-By"
	contentTypeKey = "Content-Type"
)

// Caller is who sent the request being forwarded. A nil Policy binds nobody.
type Caller struct {
	Principal auth.Principal
	Policy    *auth.PolicyEngine
	// PathUnchecked marks a request whose capability was not checked against
	// the forwarded path. A WebSocket that runs commands (console, exec/stream)
	// then needs an explicit vm:exec rule.
	PathUnchecked bool
	// ImagePull classifies possibly private images. The peer runs a forwarded
	// request as this host, which no image_scope limits, so the caller's
	// image_scope is applied here. Nil classifies none as private.
	ImagePull domain.ImagePullAuthorizer
}

// Peer is the host a request is forwarded to.
type Peer struct {
	URL string
	// Transport authenticates this host, not the caller, to the peer.
	Transport http.RoundTripper
	// Self is this host's name, sent so that the peer answers for itself.
	Self string
}

// Refusal is the answer to a request that must not be forwarded.
type Refusal struct {
	Status        int
	Title, Detail string
}

func forbidden(detail string) *Refusal {
	return &Refusal{Status: http.StatusForbidden, Title: "forbidden", Detail: detail}
}

func unreadable(err error) *Refusal {
	return &Refusal{Status: http.StatusBadGateway, Title: "vm not authorized",
		Detail: fmt.Sprintf("the VM's owner and tags could not be read from its host: %v", err)}
}

// Pass is a request that may be forwarded. A nil Pass changes nothing.
type Pass struct {
	path string // replaces the request path, when set
	// rawPrefix, when set, is path's escaped /v1/vms/{id}/; the escapes of the
	// request path below it are kept.
	rawPrefix string
	secrets   auth.VMAccess
	redact    bool
	head      bool
	// tokenCaller is sent as HeaderExecTokenCaller, when set.
	tokenCaller string
}

// Authorize decides whether r, whose decoded path on the peer is path, may be
// forwarded for c. It may replace r's body with the one that was checked.
func Authorize(r *http.Request, c Caller, peer Peer, path string) (*Pass, *Refusal) {
	route := ParseRoute(r.Method, path)
	if route.kind == routeOther {
		return nil, nil
	}
	if route.preview && c.Principal.IsOIDC() {
		// With or without a policy: the peer would take the request as this
		// host's own, not as a person's.
		return nil, forbidden(domain.ErrPreviewServicesOnly.Error())
	}
	if route.kind == routeTokens {
		return authorizeTokens(r, c, peer, route)
	}
	// Whatever the policy grants, the identity that runs in a VM may not stop,
	// change or delete it, so the VM is read for every such request.
	runsAs := route.changes && c.Principal.Subject != "" && !auth.RunsAsExempt(c.Principal)
	if c.Policy == nil {
		if !runsAs {
			return nil, nil
		}
		return authorizeRunsAs(r, c, peer, route, &Pass{})
	}
	access, _ := route.Access(c.Policy, c.Principal)
	if route.launchAll && !c.Policy.VMLaunchAccess(c.Principal, "*").All() {
		return nil, forbidden("this request also needs vm:launch for every VM the drive is attached to; " +
			"without vm:launch for all VMs it must be sent to the host it is for")
	}
	if route.console && c.PathUnchecked {
		access = c.Policy.VMGrantedAccess(c.Principal, route.caps...)
	}
	pass := &Pass{secrets: c.Policy.VMSecretAccess(c.Principal), head: r.Method == http.MethodHead}
	pass.redact = !pass.secrets.All() && !route.opaque

	var tags []string
	if route.kind == routeTags && c.Policy.MayChangeAnyTag(c.Principal) {
		route.kind = routeAction
	}
	if route.kind == routeTags {
		var err error
		if tags, err = replaceTagsBody(r); err != nil {
			return nil, &Refusal{Status: http.StatusBadRequest, Title: "invalid tags", Detail: err.Error()}
		}
	}
	exec := auth.AllVMs()
	if route.kind == routeHealth {
		exec = c.Policy.VMExecAccess(c.Principal, route.ref)
		if !exec.All() {
			command, err := replaceHealthBody(r)
			if err != nil {
				return nil, &Refusal{Status: http.StatusBadRequest, Title: "invalid health check", Detail: err.Error()}
			}
			if !command {
				exec = auth.AllVMs()
			}
		}
	}
	creates := route.creates
	if c.Policy.VMGrantedAccess(c.Principal, auth.CapVMPrivileged).All() {
		creates = createsNone
	}
	// The body is read once, by whichever check needs it first.
	var body []vmSettings
	bodyRead := false
	readSettings := func(kind createsVM) ([]vmSettings, *Refusal) {
		if !bodyRead {
			var err error
			if body, err = newVMSettings(r, kind); err != nil {
				return nil, &Refusal{Status: http.StatusBadRequest, Title: "invalid VM", Detail: err.Error()}
			}
			bodyRead = true
		}
		return body, nil
	}
	if access.All() && (creates == createsFromBody || creates == createsFromArchive) {
		settings, refusal := readSettings(creates)
		if refusal != nil {
			return nil, refusal
		}
		if refusal := checkPrivileged(c, settings); refusal != nil {
			return nil, refusal
		}
	}
	images := auth.AllImages()
	if c.ImagePull != nil {
		images = c.Policy.PrivateImageAccess(c.Principal)
	}
	// imagesOfVM: the image to check is the one of the VM in the path.
	imagesOfVM := false
	if !images.All() {
		kind := route.creates
		if route.imageBody {
			kind = createsFromBody
		}
		switch kind {
		case createsFromBody, createsFromArchive:
			settings, refusal := readSettings(kind)
			if refusal != nil {
				return nil, refusal
			}
			for _, s := range settings {
				if refusal := imageRefusal(c.ImagePull, images, s.Image); refusal != nil {
					return nil, refusal
				}
			}
		case createsFromVM:
			imagesOfVM = true
		}
	}
	if access.All() && exec.All() && route.kind != routeTags && creates != createsFromVM && !runsAs && !imagesOfVM {
		return pass, nil
	}
	if route.kind == routeRemote && !access.All() {
		return nil, forbidden("your permission is limited by a vm_scope, so this request must be sent to the host it is for")
	}
	if route.attachment != "" {
		return authorizeRunsAs(r, c, peer, route, pass)
	}

	vm, err := lookup(r.Context(), peer, route.ref)
	if err != nil {
		return nil, unreadable(err)
	}
	if !access.Allows(vm.Owner, vm.Tags) {
		if route.kind == routeLogs {
			return nil, forbidden("reading a VM's logs needs vm:logs, vm:launch or vm:exec for that VM")
		}
		return nil, forbidden(fmt.Sprintf("VM is outside the vm_scope of your %s permission", strings.Join(route.caps, " or ")))
	}
	if !exec.Allows(vm.Owner, vm.Tags) {
		return nil, forbidden("a health check that runs a command needs vm:exec for that VM")
	}
	if imagesOfVM {
		if refusal := imageRefusal(c.ImagePull, images, vm.Image); refusal != nil {
			return nil, refusal
		}
	}
	if caps := vm.privilegedCaps(); creates == createsFromVM && len(caps) > 0 {
		granted := c.Policy.VMGrantedAccess(c.Principal, caps...)
		// A clone would belong to the peer, so a scope can't cover it.
		if clone := route.kind == routeRemote; !granted.All() && (clone || !granted.Allows(vm.Owner, vm.Tags)) {
			return nil, needsPrivilegedRefusal(clone)
		}
	}
	if route.kind == routeTags {
		if err := c.Policy.CheckTagChange(c.Principal, vm.Tags, tags); err != nil {
			return nil, forbidden(err.Error())
		}
	}
	if runsAs && auth.RunsIn(c.Principal, vm.RunsAs) {
		return nil, runsInRefusal(vm)
	}
	// The ID, unlike a name, can't come to mean another VM in the meantime.
	pass.path = "/v1/vms/" + strings.Join(append([]string{vm.ID}, route.rest...), "/")
	if route.preview {
		pass.rawPrefix = "/v1/vms/" + url.PathEscape(vm.ID) + "/"
	}
	return pass, nil
}

// imageRefusal refuses ref when it is possibly private and images does not
// cover it.
func imageRefusal(pull domain.ImagePullAuthorizer, images auth.ImageAccess, ref string) *Refusal {
	if images.AllowsRef(ref) || !pull.PrivateImage(ref) {
		return nil
	}
	if images.Repositories() == "" {
		return forbidden(fmt.Sprintf("image %q is from a private registry and requires a covering image_scope", ref))
	}
	return forbidden(fmt.Sprintf("image %q is from a private registry and outside your image_scope (%s)", ref, images.Repositories()))
}

type vmRecord struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Owner string   `json:"owner"`
	Tags  []string `json:"tags"`
	// RunsAs is empty from a host too old to know it, which is the same as not
	// set.
	RunsAs string `json:"runs_as"`
	vmSettings
}

func runsInRefusal(vm *vmRecord) *Refusal {
	return forbidden(fmt.Sprintf("%q runs in VM %s, so it may not stop, change or delete it; another identity has to do that", vm.RunsAs, vm.Name))
}

// authorizeRunsAs refuses a request that would stop, change or delete the VM
// the caller runs in, and otherwise passes it with pass. Every other check was
// made before.
func authorizeRunsAs(r *http.Request, c Caller, peer Peer, route Route, pass *Pass) (*Pass, *Refusal) {
	ref := route.ref
	if route.attachment != "" {
		var refusal *Refusal
		if ref, refusal = attachedVM(r, peer, route); refusal != nil {
			return nil, refusal
		}
		if ref == "" {
			return pass, nil // detaching what no VM uses
		}
	}
	vm, err := lookup(r.Context(), peer, ref)
	if err != nil {
		return nil, unreadable(err)
	}
	if auth.RunsIn(c.Principal, vm.RunsAs) {
		return nil, runsInRefusal(vm)
	}
	if route.attachment == "" {
		// The ID, unlike a name, can't come to mean another VM in the meantime.
		pass.path = "/v1/vms/" + strings.Join(append([]string{vm.ID}, route.rest...), "/")
	}
	return pass, nil
}

// attachedVM returns the VM an attach request names, or the VM that the drive
// or device to detach is attached to, empty for none.
func attachedVM(r *http.Request, peer Peer, route Route) (string, *Refusal) {
	invalid := func(detail string) *Refusal {
		return &Refusal{Status: http.StatusBadRequest, Title: "invalid request", Detail: detail}
	}
	if route.attach {
		raw, err := readBody(r)
		if err != nil {
			return "", invalid(err.Error())
		}
		var in struct {
			VMID string `json:"vm_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return "", invalid("body must be a JSON object that names a VM in vm_id")
		}
		// The peer decodes the same bytes in the same way.
		setBody(r, raw)
		if in.VMID == "" {
			return "", invalid("vm_id is required")
		}
		return in.VMID, nil
	}
	if !plainSegment(route.ref) {
		return "", invalid("invalid " + route.attachment + " reference")
	}
	body, err := getJSON(r.Context(), peer, "/v1/"+route.attachment+"/"+route.ref)
	if err != nil {
		return "", &Refusal{Status: http.StatusBadGateway, Title: "vm not authorized",
			Detail: fmt.Sprintf("the VM it is attached to could not be read from its host: %v", err)}
	}
	var rec struct {
		VMID *string `json:"vm_id"`
	}
	if err := json.Unmarshal(body, &rec); err != nil {
		return "", &Refusal{Status: http.StatusBadGateway, Title: "vm not authorized", Detail: "unexpected response from the VM's host"}
	}
	if rec.VMID == nil {
		return "", nil
	}
	return *rec.VMID, nil
}

// lookup reads a VM's owner, tags and settings from its host.
func lookup(ctx context.Context, peer Peer, ref string) (*vmRecord, error) {
	if !plainSegment(ref) || ref == "events" {
		return nil, errors.New("invalid VM reference")
	}
	body, err := getJSON(ctx, peer, "/v1/vms/"+ref)
	if err != nil {
		return nil, err
	}
	var vm vmRecord
	if err := json.Unmarshal(body, &vm); err != nil {
		return nil, errors.New("unexpected response")
	}
	// Every version sends tags, as [] when there are none.
	if vm.Tags == nil || !plainSegment(vm.ID) || (vm.ID != ref && vm.Name != ref) {
		return nil, errors.New("unexpected response")
	}
	return &vm, nil
}

// getJSON reads path from the peer, as this host.
func getJSON(ctx context.Context, peer Peer, path string) ([]byte, error) {
	u, err := url.Parse(peer.URL)
	if err != nil {
		return nil, errors.New("invalid peer URL")
	}
	u.Path, u.RawPath, u.RawQuery = path, "", ""
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	self := strings.TrimSpace(peer.Self)
	if self == "" {
		self = "nexus"
	}
	req.Header.Set(headerFwdBy, self)
	client := &http.Client{
		Transport:     peer.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return readJSON(resp)
}

func plainSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.Contains(s, "/")
}

// replaceTagsBody reads the tags r asks for and makes them, re-encoded, r's
// body, so the peer can't read the request differently than it was checked.
func replaceTagsBody(r *http.Request) ([]string, error) {
	raw, err := readBody(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("body must be a JSON object with a tags list")
	}
	if in.Tags == nil {
		return nil, errors.New("tags is required")
	}
	return in.Tags, replaceBody(r, in)
}

// replaceHealthBody reads the health check r asks for, makes it, re-encoded, r's
// body like replaceTagsBody, and reports whether it runs a command.
func replaceHealthBody(r *http.Request) (command bool, err error) {
	raw, err := readBody(r)
	if err != nil {
		return false, err
	}
	var in struct {
		domain.HealthCheck
		Disabled bool `json:"disabled,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return false, fmt.Errorf("body must be a health check: %w", err)
	}
	return len(in.Command) > 0, replaceBody(r, in)
}

func readBody(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBodyBytes {
		return nil, errors.New("request body is too large")
	}
	return raw, nil
}

func replaceBody(r *http.Request, v any) error {
	out, err := json.Marshal(v)
	if err != nil {
		return err
	}
	setBody(r, out)
	return nil
}

// setBody makes raw, which is JSON, r's body.
func setBody(r *http.Request, raw []byte) {
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	r.TransferEncoding = nil
	r.Header = r.Header.Clone()
	r.Header.Set(contentTypeKey, "application/json")
	r.Header.Del("Content-Length")
	r.Header.Del("Content-Encoding")
}

// Rewrite applies the decision to the outgoing request.
func (p *Pass) Rewrite(out *http.Request) {
	out.Header.Del(HeaderExecTokenCaller) // never the client's own
	if p == nil {
		return
	}
	if p.tokenCaller != "" {
		out.Header.Set(HeaderExecTokenCaller, p.tokenCaller)
	}
	if p.path != "" {
		raw := ""
		if segs := strings.SplitN(out.URL.EscapedPath(), "/", 5); p.rawPrefix != "" && len(segs) == 5 {
			// url.URL ignores a RawPath that does not decode to Path.
			raw = p.rawPrefix + segs[4]
		}
		out.URL.Path, out.URL.RawPath = p.path, raw
	}
	if p.redact {
		// The response is read here. Without this header the transport
		// handles compression by itself.
		out.Header.Del("Accept-Encoding")
	}
}

// ModifyResponse removes the environments the caller may not read. An error
// means the response must not be passed on.
func (p *Pass) ModifyResponse(resp *http.Response) error {
	if p == nil || !p.redact || p.head || resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, err := readJSON(resp)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if len(bytes.TrimSpace(body)) > 0 {
		if body, err = redactVMs(body, p.secrets); err != nil {
			return err
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Header.Set("Content-Length", fmt.Sprint(len(body)))
	resp.Header.Del("ETag")
	return nil
}

func readJSON(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVMBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxVMBytes {
		return nil, errors.New("peer response is too large")
	}
	if len(body) == 0 {
		return body, nil
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return nil, fmt.Errorf("unexpected content encoding %q", enc)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get(contentTypeKey)); err != nil || mt != "application/json" {
		return nil, fmt.Errorf("unexpected content type %q", resp.Header.Get(contentTypeKey))
	}
	return body, nil
}

// redactVMs drops env from each VM in a JSON VM or list of VMs unless access
// covers it. Other values are returned as they are.
func redactVMs(body []byte, access auth.VMAccess) ([]byte, error) {
	if body = bytes.TrimSpace(body); body[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, errors.New("unexpected peer response")
		}
		for i, item := range items {
			if len(item) == 0 || item[0] != '{' {
				continue
			}
			out, err := redactVMs(item, access)
			if err != nil {
				return nil, err
			}
			items[i] = out
		}
		return json.Marshal(items)
	}
	var vm map[string]json.RawMessage
	if err := json.Unmarshal(body, &vm); err != nil {
		return nil, errors.New("unexpected peer response")
	}
	if _, ok := vm["env"]; !ok {
		return body, nil
	}
	var rec vmRecord
	if err := json.Unmarshal(body, &rec); err != nil || !access.Allows(rec.Owner, rec.Tags) {
		delete(vm, "env")
	}
	return json.Marshal(vm)
}
