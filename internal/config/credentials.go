// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultDaemonProbeTimeout bounds health-probing when selecting a live daemon from a failover list.
const DefaultDaemonProbeTimeout = 1500 * time.Millisecond

// ClientConfig holds discovered client connection settings from .nexus/config.yaml
// or $XDG_CONFIG_HOME/nexus/config.yaml.
type ClientConfig struct {
	Daemon   string
	Daemons  []string
	URL      string
	Identity string
	Dir      string
}

// DiscoveryOptions configures workspace/XDG client credential and daemon resolution.
type DiscoveryOptions struct {
	CredentialsFile string
	Identity        string
	StartDir        string
}

// ResolvedClient holds the discovered bearer token, resolved path, and default daemon URLs.
type ResolvedClient struct {
	Token           string
	CredentialsPath string
	DaemonURL       string
	DaemonURLs      []string
	Identity        string
}

// ConfigSearchDirs returns candidate Nexus client config directories in precedence order:
// walking upward from startDir (or CWD) looking for .nexus/, followed by $XDG_CONFIG_HOME/nexus/.
func ConfigSearchDirs(startDir string) []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(dir string) {
		clean := filepath.Clean(dir)
		if seen[clean] {
			return
		}
		if info, err := os.Stat(clean); err == nil && info.IsDir() {
			seen[clean] = true
			dirs = append(dirs, clean)
		}
	}

	cur := strings.TrimSpace(startDir)
	if cur == "" {
		if wd, err := os.Getwd(); err == nil {
			cur = wd
		}
	}
	if cur != "" {
		if abs, err := filepath.Abs(cur); err == nil {
			cur = abs
		}
		for {
			add(filepath.Join(cur, ".nexus"))
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	add(GetPaths().ConfigDir)
	return dirs
}

// ResolveClientCredentials discovers an agent/user credential token and default daemon URL
// without leaking raw secret contents in error messages.
//
// Token resolution order:
//  1. Explicit CredentialsFile, NEXUS_CREDENTIALS_FILE, or NEXUS_TOKEN_FILE; or NEXUS_TOKEN
//  2. Walking upward from CWD for .nexus/, then $XDG_CONFIG_HOME/nexus/:
//     - <dir>/identities/<identity> chosen via explicit Identity > NEXUS_IDENTITY > <dir>/config.yaml 'identity:' > sole file in identities/
//     - legacy <dir>/credentials single-file fallback
func ResolveClientCredentials(opts DiscoveryOptions) (ResolvedClient, error) {
	var out ResolvedClient
	dirs := ConfigSearchDirs(opts.StartDir)

	// Pick default daemon failover list from NEXUS_DAEMONS or highest-priority config.yaml.
	if envDaemons := strings.TrimSpace(os.Getenv("NEXUS_DAEMONS")); envDaemons != "" {
		if urls := normalizeDaemonURLs("", strings.Split(envDaemons, ","), "", nil); len(urls) > 0 {
			out.DaemonURLs = urls
			out.DaemonURL = urls[0]
		}
	}
	for _, dir := range dirs {
		cc, err := readClientConfigYAML(filepath.Join(dir, "config.yaml"))
		if err != nil {
			return out, err
		}
		if len(out.DaemonURLs) == 0 && len(cc.Daemons) > 0 {
			out.DaemonURLs = cc.Daemons
			out.DaemonURL = cc.Daemons[0]
		}
	}

	explicit := strings.TrimSpace(opts.CredentialsFile)
	if explicit == "" {
		if v := strings.TrimSpace(os.Getenv("NEXUS_CREDENTIALS_FILE")); v != "" {
			explicit = v
		} else if v := strings.TrimSpace(os.Getenv("NEXUS_TOKEN_FILE")); v != "" {
			explicit = v
		}
	}
	if explicit != "" {
		tok, p, err := readCredentialFileRequired(explicit)
		if err != nil {
			return out, err
		}
		out.Token = tok
		out.CredentialsPath = p
		return out, nil
	}
	if envTok := strings.TrimSpace(os.Getenv("NEXUS_TOKEN")); envTok != "" {
		out.Token = envTok
		return out, nil
	}

	explicitID := strings.TrimSpace(opts.Identity)
	if explicitID == "" {
		explicitID = strings.TrimSpace(os.Getenv("NEXUS_IDENTITY"))
	}
	if err := validateIdentityName(explicitID); err != nil {
		return out, err
	}

	if explicitID != "" {
		var available []string
		for _, dir := range dirs {
			cand := filepath.Join(dir, "identities", explicitID)
			if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
				tok, p, err := readCredentialFileRequired(cand)
				if err != nil {
					return out, err
				}
				out.Token = tok
				out.CredentialsPath = p
				out.Identity = explicitID
				return out, nil
			}
			names, _ := listIdentityNames(filepath.Join(dir, "identities"))
			available = append(available, names...)
		}
		if len(available) > 0 {
			return out, fmt.Errorf("identity %q credentials not found (available: %s)", explicitID, strings.Join(dedupeSorted(available), ", "))
		}
		return out, fmt.Errorf("identity %q credentials not found", explicitID)
	}

	for _, dir := range dirs {
		idDir := filepath.Join(dir, "identities")
		cc, err := readClientConfigYAML(filepath.Join(dir, "config.yaml"))
		if err != nil {
			return out, err
		}
		if cc.Identity != "" {
			if err := validateIdentityName(cc.Identity); err != nil {
				return out, err
			}
			cand := filepath.Join(idDir, cc.Identity)
			if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
				tok, p, err := readCredentialFileRequired(cand)
				if err != nil {
					return out, err
				}
				out.Token = tok
				out.CredentialsPath = p
				out.Identity = cc.Identity
				return out, nil
			}
			names, _ := listIdentityNames(idDir)
			if len(names) > 0 {
				return out, fmt.Errorf("configured identity %q not found in %s (available: %s)", cc.Identity, idDir, strings.Join(names, ", "))
			}
			return out, fmt.Errorf("configured identity %q not found in %s", cc.Identity, idDir)
		}

		names, dirExists := listIdentityNames(idDir)
		if dirExists {
			if len(names) == 1 {
				tok, p, err := readCredentialFileRequired(filepath.Join(idDir, names[0]))
				if err != nil {
					return out, err
				}
				out.Token = tok
				out.CredentialsPath = p
				out.Identity = names[0]
				return out, nil
			}
			if len(names) > 1 {
				return out, fmt.Errorf("multiple identities found in %s (%s); set --identity, NEXUS_IDENTITY, or 'identity:' in %s",
					idDir, strings.Join(names, ", "), filepath.Join(dir, "config.yaml"))
			}
		}

		legacyPath := filepath.Join(dir, "credentials")
		if info, statErr := os.Stat(legacyPath); statErr == nil && !info.IsDir() {
			tok, p, err := readCredentialFileRequired(legacyPath)
			if err != nil {
				return out, err
			}
			out.Token = tok
			out.CredentialsPath = p
			return out, nil
		}
	}

	return out, nil
}

func validateIdentityName(name string) error {
	if name == "" {
		return nil
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid identity name %q", name)
	}
	return nil
}

func readClientConfigYAML(cfgPath string) (ClientConfig, error) {
	info, err := os.Stat(cfgPath)
	if err != nil || info.IsDir() {
		return ClientConfig{}, nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("read config %s: %w", cfgPath, err)
	}
	var parsed struct {
		Daemon   string   `yaml:"daemon"`
		Daemons  []string `yaml:"daemons"`
		URL      string   `yaml:"url"`
		URLs     []string `yaml:"urls"`
		Identity string   `yaml:"identity"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return ClientConfig{}, fmt.Errorf("parse config %s: %w", cfgPath, err)
	}
	return ClientConfig{
		Daemon:   strings.TrimRight(strings.TrimSpace(parsed.Daemon), "/"),
		Daemons:  normalizeDaemonURLs(parsed.Daemon, parsed.Daemons, parsed.URL, parsed.URLs),
		URL:      strings.TrimRight(strings.TrimSpace(parsed.URL), "/"),
		Identity: strings.TrimSpace(parsed.Identity),
		Dir:      filepath.Dir(cfgPath),
	}, nil
}

func normalizeDaemonURLs(daemon string, daemons []string, singleURL string, urls []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		norm := strings.TrimRight(strings.TrimSpace(raw), "/")
		if norm == "" || seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, norm)
	}
	add(daemon)
	for _, d := range daemons {
		add(d)
	}
	add(singleURL)
	for _, u := range urls {
		add(u)
	}
	return out
}

// SelectHealthyDaemon probes candidate URLs concurrently and returns the first healthy URL
// in priority order. Single-URL slices return immediately without probing, and if every
// candidate is unreachable or unhealthy it falls back to urls[0].
func SelectHealthyDaemon(ctx context.Context, urls []string, probeTimeout time.Duration) string {
	if len(urls) == 0 {
		return ""
	}
	if len(urls) == 1 {
		return urls[0]
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if probeTimeout <= 0 {
		probeTimeout = DefaultDaemonProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	hc := &http.Client{
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: probeTimeout}).DialContext,
			TLSHandshakeTimeout: probeTimeout,
			TLSClientConfig:     ClientTLS(),
			DisableKeepAlives:   true,
		},
	}

	results := make([]chan bool, len(urls))
	for i, u := range urls {
		ch := make(chan bool, 1)
		results[i] = ch
		go func(baseURL string, out chan<- bool) {
			out <- probeDaemonHealth(probeCtx, hc, baseURL)
		}(u, ch)
	}

	for i := range urls {
		if <-results[i] {
			cancel()
			return urls[i]
		}
	}
	return urls[0]
}

func probeDaemonHealth(ctx context.Context, hc *http.Client, baseURL string) bool {
	base := strings.TrimRight(baseURL, "/")
	code, ok := probeHealthEndpoint(ctx, hc, base+"/v1/health")
	if ok {
		return true
	}
	if code == http.StatusNotFound {
		_, fallbackOK := probeHealthEndpoint(ctx, hc, base+"/health")
		return fallbackOK
	}
	return false
}

func probeHealthEndpoint(ctx context.Context, hc *http.Client, url string) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, false
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, false
	}
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.StatusCode >= 200 && resp.StatusCode < 300
}

func listIdentityNames(idDir string) ([]string, bool) {
	entries, err := os.ReadDir(idDir)
	if err != nil {
		return nil, false
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, true
}

func dedupeSorted(vals []string) []string {
	seen := make(map[string]bool, len(vals))
	var out []string
	for _, v := range vals {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func readCredentialFileRequired(path string) (string, string, error) {
	info, statErr := os.Stat(path)
	if statErr != nil {
		return "", path, fmt.Errorf("stat credentials file %s: %w", path, statErr)
	}
	if info.IsDir() {
		return "", path, fmt.Errorf("credentials path %s is a directory", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", path, fmt.Errorf("read credentials file %s: %w", path, err)
	}
	tok, err := ParseCredentialToken(data)
	if err != nil {
		return "", path, fmt.Errorf("invalid credentials file %s: %w", path, err)
	}
	return tok, path, nil
}

// ParseCredentialToken parses an API key or bearer token from raw file bytes without
// echoing secret content in errors.
func ParseCredentialToken(data []byte) (string, error) {
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, prefix := range []string{"token=", "NEXUS_TOKEN="} {
			if strings.HasPrefix(line, prefix) {
				val := strings.TrimSpace(strings.TrimPrefix(line, prefix))
				val = strings.Trim(val, `"'`)
				if val != "" {
					return val, nil
				}
			}
		}
		return line, nil
	}
	return "", errors.New("credentials file contains no token")
}
