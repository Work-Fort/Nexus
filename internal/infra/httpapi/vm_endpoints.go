// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// metricsBodyLimit bounds a forwarded metrics response.
	metricsBodyLimit = 10 << 20
	// metricsTimeout bounds a forwarded metrics request.
	metricsTimeout = 10 * time.Second
)

// promSDTarget is one target group of Prometheus HTTP service discovery.
type promSDTarget struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

// promSDTargets returns the HTTP SD target groups for the metrics endpoints of
// the running VMs in vms. addr is the node address scrapes go to; each target
// is scraped through Nexus at /v1/vms/{id}/endpoints/{name}/metrics.
func promSDTargets(vms []*domain.VM, addr string) []promSDTarget {
	out := []promSDTarget{}
	for _, vm := range vms {
		if vm == nil || vm.State != domain.VMStateRunning {
			continue
		}
		for _, e := range vm.Endpoints {
			if !e.HasRole(domain.EndpointRoleMetrics) {
				continue
			}
			labels := map[string]string{}
			for k, v := range vm.AllLabels() {
				labels["__meta_nexus_vm_label_"+promLabelName(k)] = v
			}
			labels["__meta_nexus_project_id"] = vm.ProjectID
			labels["__meta_nexus_vm_id"] = vm.ID
			labels["__meta_nexus_vm_name"] = vm.Name
			labels["__meta_nexus_endpoint_name"] = e.Name
			labels["__meta_nexus_node_id"] = vm.NodeID
			labels["__metrics_path__"] = "/v1/vms/" + url.PathEscape(vm.ID) + "/endpoints/" + url.PathEscape(e.Name) + "/metrics"
			out = append(out, promSDTarget{Targets: []string{addr}, Labels: labels})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Labels, out[j].Labels
		if a["__meta_nexus_vm_id"] != b["__meta_nexus_vm_id"] {
			return a["__meta_nexus_vm_id"] < b["__meta_nexus_vm_id"]
		}
		return a["__meta_nexus_endpoint_name"] < b["__meta_nexus_endpoint_name"]
	})
	return out
}

// promLabelName turns a VM label key into a Prometheus label name part:
// every character outside [a-zA-Z0-9_] becomes '_'.
func promLabelName(k string) string {
	b := []byte(k)
	for i, c := range b {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			b[i] = '_'
		}
	}
	return string(b)
}

// handlePrometheusSD serves GET /v1/sd/prometheus: Prometheus HTTP service
// discovery for the metrics endpoints of this node's running VMs that the
// caller's vm:metrics rules cover (node:admin sees them all), so a scoped
// scraper is never handed targets that would refuse it. Targets name the
// operator-set advertised address (advertise_address with the listener's
// port), or the address the request reached when none is set, so scrapes come
// back through Nexus.
func handlePrometheusSD(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vms, err := svc.ListVMs(r.Context(), domain.VMFilter{})
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if access := svc.MetricsAccess(r.Context()); !access.All() {
			vms = slices.DeleteFunc(vms, func(vm *domain.VM) bool {
				return vm == nil || !access.Allows(vm.Owner, vm.Tags)
			})
		}
		addr := svc.AdvertisedAddress()
		if addr == "" {
			addr = r.Host
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(promSDTargets(vms, addr))
	}
}

// metricsClient forwards scrapes to VMs. It never follows redirects, so a
// VM can't send the request elsewhere. TLS to an https endpoint inside the VM
// is not verified: the VM's own certificate names nothing Nexus could check,
// and the VM is reached on its private address.
var metricsClient = &http.Client{
	Timeout: metricsTimeout,
	Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
		ResponseHeaderTimeout: metricsTimeout,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// handleVMEndpointMetrics serves GET /v1/vms/{id}/endpoints/{name}/metrics:
// it forwards the scrape to the endpoint's port and path inside the VM, with
// a bounded body and timeout.
func handleVMEndpointMetrics(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vm, err := svc.GetVM(r.Context(), r.PathValue("id"))
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				writeJSONError(w, http.StatusNotFound, "vm not found")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := svc.CheckMetrics(r.Context(), vm); err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		ep, ok := vm.Endpoint(r.PathValue("name"))
		if !ok || !ep.HasRole(domain.EndpointRoleMetrics) {
			writeJSONError(w, http.StatusNotFound, "vm has no metrics endpoint of that name")
			return
		}
		if vm.State != domain.VMStateRunning || vm.IP == "" {
			writeJSONError(w, http.StatusServiceUnavailable, "vm is not running")
			return
		}
		status, header, body, err := forwardMetrics(r.Context(), vm.IP, ep, r.Header.Get("Accept"))
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		if ct := header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

// errMetricsTooLarge is returned for a metrics response over metricsBodyLimit.
var errMetricsTooLarge = errors.New("metrics response is larger than 10 MB")

// forwardMetrics fetches ep's metrics from the VM at ip.
func forwardMetrics(ctx context.Context, ip string, ep domain.VMEndpoint, accept string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, metricsTimeout)
	defer cancel()
	scheme := "http"
	if ep.Protocol == "https" {
		scheme = "https"
	}
	u := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(ep.Port)) + ep.MetricsPath()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := metricsClient.Do(req)
	if err != nil {
		return 0, nil, nil, errors.New("metrics endpoint unreachable")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, metricsBodyLimit+1))
	if err != nil {
		return 0, nil, nil, errors.New("reading metrics failed")
	}
	if len(body) > metricsBodyLimit {
		return 0, nil, nil, errMetricsTooLarge
	}
	return resp.StatusCode, resp.Header, body, nil
}
