// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// previewTransport reaches VMs' preview endpoints. Like metricsClient it uses
// no proxy and does not verify an https endpoint's certificate, which names
// nothing Nexus could check. It speaks HTTP/1.1 only, as WebSockets need, and
// sets no response timeout: the caller leaving or the VM stopping ends a wait.
var previewTransport http.RoundTripper = &http.Transport{
	Proxy:               nil,
	DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
	TLSHandshakeTimeout: 5 * time.Second,
	DisableCompression:  true, // bodies pass as the VM encoded them
	MaxIdleConns:        64,
	IdleConnTimeout:     30 * time.Second,
}

// previewResponseDrops are response headers with effects beyond the preview's
// own path, on the whole origin that Nexus is served from. The VM never gets
// a cookie back, so setting one could only affect other pages.
var previewResponseDrops = []string{"Set-Cookie", "Clear-Site-Data", "Service-Worker-Allowed", "Content-Security-Policy-Report-Only"}

// previewCSP replaces the VM's own policy on every response. A browser that
// opens a preview on the Nexus origin runs no script of it and gives it an
// opaque origin. A gateway that serves previews from an origin of their own
// sets its own policy instead.
const previewCSP = "sandbox"

// handleVMPreview serves /v1/vms/{id}/endpoints/{name}/proxy/{path...}: it
// proxies HTTP requests and WebSockets to a preview endpoint of a running VM.
// The target comes only from the VM's record, and no credential of the caller
// reaches the VM.
func handleVMPreview(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vm, err := svc.GetVM(r.Context(), r.PathValue("id"))
		if err != nil {
			writePreviewLookupError(w, err)
			return
		}
		if err := svc.CheckPreview(r.Context(), vm); err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		ep, ok := vm.Endpoint(r.PathValue("name"))
		if !ok || !ep.HasRole(domain.EndpointRolePreview) || (ep.Protocol != "http" && ep.Protocol != "https") {
			writeJSONError(w, http.StatusNotFound, "vm has no preview endpoint of that name")
			return
		}
		// Watch for a stop first and read the state after, to miss none.
		ctx, cancel := svc.UntilStopped(r.Context(), vm.ID)
		defer cancel()
		if vm, err = svc.GetVM(ctx, vm.ID); err != nil {
			writePreviewLookupError(w, err)
			return
		}
		if vm.State != domain.VMStateRunning || vm.IP == "" {
			writeJSONError(w, http.StatusServiceUnavailable, "vm is not running")
			return
		}
		clearDeadlines(w) // uploads, streams and WebSockets last as long as they need
		previewProxy(vm, ep).ServeHTTP(&previewWriter{ResponseWriter: w, cancel: cancel}, r.WithContext(ctx))
	}
}

func writePreviewLookupError(w http.ResponseWriter, err error) {
	if errors.Is(err, domain.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "vm not found")
		return
	}
	writeJSONError(w, http.StatusInternalServerError, err.Error())
}

// previewProxy returns the proxy to ep of vm. Redirects go back to the caller:
// a reverse proxy never follows them.
func previewProxy(vm *domain.VM, ep domain.VMEndpoint) *httputil.ReverseProxy {
	host := net.JoinHostPort(vm.IP, strconv.Itoa(ep.Port))
	return &httputil.ReverseProxy{
		Transport:     previewTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			path, rawPath := previewPath(pr.In.URL)
			pr.Out.URL = &url.URL{Scheme: ep.Protocol, Host: host, Path: path, RawPath: rawPath, RawQuery: pr.In.URL.RawQuery}
			pr.Out.Host = ""
			stripCallerHeaders(pr.Out.Header)
		},
		ModifyResponse: func(resp *http.Response) error {
			for _, h := range previewResponseDrops {
				resp.Header.Del(h)
			}
			resp.Header.Set("Content-Security-Policy", previewCSP)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Debug("vm preview", "vm", vm.ID, "endpoint", ep.Name, "err", err)
			if errors.Is(context.Cause(r.Context()), app.ErrVMStopped) {
				writeJSONError(w, http.StatusServiceUnavailable, "vm is not running")
				return
			}
			writeJSONError(w, http.StatusBadGateway, "preview endpoint unreachable")
		},
	}
}

// previewPath returns the path below /v1/vms/{id}/endpoints/{name}/proxy,
// decoded and as it was escaped; "/" when there is none.
func previewPath(u *url.URL) (path, rawPath string) {
	segs := strings.SplitN(u.EscapedPath(), "/", 8) // "", v1, vms, id, endpoints, name, proxy[, path]
	if len(segs) < 8 {
		return "/", ""
	}
	rawPath = "/" + segs[7]
	path, err := url.PathUnescape(rawPath)
	if err != nil { // the server already decoded it once
		return "/", ""
	}
	return path, rawPath
}

// stripCallerHeaders removes what identifies or authenticates the caller to
// Nexus, or names the route the request took. Origin goes too: the VM must
// not take a page of the Nexus origin for one of its own.
func stripCallerHeaders(h http.Header) {
	for name := range h {
		switch l := strings.ToLower(name); {
		case strings.HasPrefix(l, "x-nexus-"), strings.HasPrefix(l, "x-forwarded-"):
			delete(h, name)
		case l == "authorization", l == "proxy-authorization", l == "cookie", l == "origin", l == "forwarded", l == "x-real-ip":
			delete(h, name)
		}
	}
}

// previewWriter ends the proxied connection as soon as the caller of an
// upgraded one leaves. The reverse proxy alone would only half-close the VM's
// side and wait for the VM.
type previewWriter struct {
	http.ResponseWriter
	cancel func()
}

func (w *previewWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *previewWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &previewConn{Conn: conn, cancel: w.cancel}, brw, nil
}

type previewConn struct {
	net.Conn
	cancel func()
}

func (c *previewConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.cancel()
	}
	return n, err
}
