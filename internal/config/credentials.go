// SPDX-License-Identifier: Apache-2.0
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ClientConfig holds discovered client connection settings from .nexus/config.yaml
// or $XDG_CONFIG_HOME/nexus/config.yaml.
type ClientConfig struct {
	Daemon   string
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

// ResolvedClient holds the discovered bearer token, resolved path, and default daemon URL.
type ResolvedClient struct {
	Token           string
	CredentialsPath string
	DaemonURL       string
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

	// Pick default daemon URL from the highest-priority config.yaml that specifies daemon or url.
	for _, dir := range dirs {
		cc, err := readClientConfigYAML(filepath.Join(dir, "config.yaml"))
		if err != nil {
			return out, err
		}
		if out.DaemonURL == "" {
			if cc.Daemon != "" {
				out.DaemonURL = cc.Daemon
			} else if cc.URL != "" {
				out.DaemonURL = cc.URL
			}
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
		Daemon   string `yaml:"daemon"`
		URL      string `yaml:"url"`
		Identity string `yaml:"identity"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return ClientConfig{}, fmt.Errorf("parse config %s: %w", cfgPath, err)
	}
	return ClientConfig{
		Daemon:   strings.TrimRight(strings.TrimSpace(parsed.Daemon), "/"),
		URL:      strings.TrimRight(strings.TrimSpace(parsed.URL), "/"),
		Identity: strings.TrimSpace(parsed.Identity),
		Dir:      filepath.Dir(cfgPath),
	}, nil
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
