// SPDX-License-Identifier: Apache-2.0

// Package credentials validates a provider shared-config credentials file
// before the provider SDK sees it. Only credential helpers are accepted:
// a profile with credential_process, or a role assumed (role_arn) from a
// source_profile chain that ends in one. Static keys, SSO and web-identity
// profiles are refused. The file is read by name only; environment
// variables and the instance metadata service are never consulted.
package credentials

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrRefused is wrapped by every error that refuses a credentials file or
// profile because of its contents or its file permissions.
var ErrRefused = errors.New("cloud credentials refused")

// Profile is the validated result of Check.
type Profile struct {
	// Name is the profile that was asked for.
	Name string
	// CredentialProcess is the helper command of the last profile in Chain.
	CredentialProcess string
	// Chain lists the profile names followed, starting with Name.
	Chain []string
	// RoleARN is the named profile's role_arn, empty if it sets none.
	RoleARN string
	// Roles are the roles to assume on top of the helper's credentials, in
	// order: Roles[0] is assumed with the helper's credentials, each later
	// role with the credentials of the one before it. Empty when no
	// profile in Chain sets role_arn.
	Roles []Role
}

// Role is one role_arn hop of a profile chain.
type Role struct {
	// Profile is the profile that sets the role.
	Profile string
	// ARN is the profile's role_arn.
	ARN string
	// SessionName is role_session_name, empty for the provider default.
	SessionName string
	// ExternalID is external_id, empty when not set.
	ExternalID string
	// Duration is duration_seconds, zero for the provider default.
	Duration time.Duration
}

// staticKeys are long-lived secrets that must never appear in the chain.
var staticKeys = []string{"aws_access_key_id", "aws_secret_access_key", "aws_session_token"}

// unsupportedKeys select credential sources other than a helper.
var unsupportedKeys = []string{
	"sso_session", "sso_start_url", "sso_account_id", "sso_role_name",
	"web_identity_token_file", "credential_source", "mfa_serial",
}

// unsupportedPrefix selects any SSO setting not listed in unsupportedKeys.
const unsupportedPrefix = "sso_"

// envKeys are the environment variables reported by StaticKeysInEnv.
var envKeys = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}

// Check validates a provider shared-config credentials file for one account.
// It reads only the named file; never environment variables or instance metadata.
// uid is the user that must own the file (os.Getuid() in production).
func Check(path, profile string, uid int) (*Profile, error) {
	if profile == "" {
		profile = "default"
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: credentials file %s does not exist; create it or fix credentials_file", ErrRefused, path)
		}
		return nil, fmt.Errorf("open credentials file %s: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat credentials file %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: credentials file %s is not a regular file", ErrRefused, path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%w: cannot determine owner of credentials file %s", ErrRefused, path)
	}
	if int(st.Uid) != uid {
		return nil, fmt.Errorf("%w: credentials file %s is owned by uid %d, want uid %d; fix with chown %d %s",
			ErrRefused, path, st.Uid, uid, uid, path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("%w: credentials file %s has mode %04o, group or others can access it; fix with chmod 600 %s",
			ErrRefused, path, perm, path)
	}

	sections, err := parse(f)
	if err != nil {
		return nil, fmt.Errorf("%w: credentials file %s: %v", ErrRefused, path, err)
	}
	return resolve(path, profile, sections)
}

func resolve(path, profile string, sections map[string]map[string]string) (*Profile, error) {
	out := &Profile{Name: profile}
	seen := map[string]bool{}
	name := profile
	for {
		if seen[name] {
			return nil, fmt.Errorf("%w: credentials file %s: source_profile cycle: %s -> %s",
				ErrRefused, path, strings.Join(out.Chain, " -> "), name)
		}
		seen[name] = true
		out.Chain = append(out.Chain, name)

		keys, ok := sections[name]
		if !ok {
			if len(out.Chain) == 1 {
				return nil, fmt.Errorf("%w: credentials file %s has no profile %q", ErrRefused, path, name)
			}
			return nil, fmt.Errorf("%w: credentials file %s has no profile %q (source_profile of %q)",
				ErrRefused, path, name, out.Chain[len(out.Chain)-2])
		}
		if found := present(keys, staticKeys); len(found) > 0 {
			return nil, fmt.Errorf("%w: profile %q in %s carries static keys (%s); remove them and use credential_process",
				ErrRefused, name, path, strings.Join(found, ", "))
		}
		if found := unsupported(keys); len(found) > 0 {
			return nil, fmt.Errorf("%w: profile %q in %s uses an unsupported credential source (%s); use credential_process",
				ErrRefused, name, path, strings.Join(found, ", "))
		}

		helper := keys["credential_process"]
		source := keys["source_profile"]
		role := keys["role_arn"]
		if name == profile {
			out.RoleARN = role
		}
		var hop *Role
		if role != "" {
			hop = &Role{Profile: name, ARN: role, SessionName: keys["role_session_name"], ExternalID: keys["external_id"]}
			if v := keys["duration_seconds"]; v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n <= 0 {
					return nil, fmt.Errorf("%w: profile %q in %s has a bad duration_seconds; use a positive number of seconds",
						ErrRefused, name, path)
				}
				hop.Duration = time.Duration(n) * time.Second
			}
		}
		if role != "" && source == "" {
			return nil, fmt.Errorf("%w: profile %q in %s has role_arn but no source_profile; set source_profile to a profile with credential_process",
				ErrRefused, name, path)
		}
		if helper != "" && source != "" {
			return nil, fmt.Errorf("%w: profile %q in %s has both credential_process and source_profile, which is ambiguous; keep only one",
				ErrRefused, name, path)
		}
		if hop != nil {
			// Walking outward-in; Roles is kept helper-first.
			out.Roles = append([]Role{*hop}, out.Roles...)
		}
		if helper != "" {
			out.CredentialProcess = helper
			return out, nil
		}
		if source == "" {
			return nil, fmt.Errorf("%w: profile %q in %s has no credential_process; a credential helper is required",
				ErrRefused, name, path)
		}
		name = source
	}
}

// present returns the names of keys (never their values) set in m.
func present(m map[string]string, keys []string) []string {
	var found []string
	for _, k := range keys {
		if _, ok := m[k]; ok {
			found = append(found, k)
		}
	}
	return found
}

// unsupported returns the names of keys in m that select a credential source
// other than a helper: unsupportedKeys plus any sso_ setting, sorted.
func unsupported(m map[string]string) []string {
	found := present(m, unsupportedKeys)
	for k := range m {
		if strings.HasPrefix(k, unsupportedPrefix) && !slices.Contains(found, k) {
			found = append(found, k)
		}
	}
	sort.Strings(found)
	return found
}

// parse reads the AWS shared-config INI format. Section names are mapped to
// profile names: [default], [profile NAME] and [NAME]. sso-session and
// services sections are skipped. Errors never quote file content.
func parse(r io.Reader) (map[string]map[string]string, error) {
	sections := map[string]map[string]string{}
	var cur map[string]string // nil: before any section or in a skipped section
	inSection := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			// Continuation line (nested settings such as s3 = ...).
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				return nil, fmt.Errorf("line %d: malformed section header", lineNo)
			}
			inSection = true
			name, ok := profileName(strings.TrimSpace(line[1:end]))
			if !ok {
				cur = nil
				continue
			}
			if sections[name] == nil {
				sections[name] = map[string]string{}
			}
			cur = sections[name]
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		if !inSection {
			return nil, fmt.Errorf("line %d: setting outside any section", lineNo)
		}
		if cur == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		cur[key] = strings.TrimSpace(line[eq+1:])
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read: %v", err)
	}
	return sections, nil
}

// profileName maps a section header to a profile name; ok is false for
// sections that are not profiles.
func profileName(header string) (string, bool) {
	fields := strings.Fields(header)
	switch {
	case len(fields) == 0:
		return "", false
	case len(fields) == 1:
		return fields[0], true
	case len(fields) == 2 && fields[0] == "profile":
		return fields[1], true
	default:
		// sso-session, services and anything else unknown.
		return "", false
	}
}

// StaticKeysInEnv returns the names (never the values) of the long-lived AWS
// key variables set non-empty in environ, sorted, for a startup warning.
func StaticKeysInEnv(environ []string) []string {
	var found []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			continue
		}
		for _, want := range envKeys {
			if k == want {
				found = append(found, k)
			}
		}
	}
	sort.Strings(found)
	// Remove duplicates if environ lists a name twice.
	out := found[:0]
	for i, k := range found {
		if i == 0 || k != found[i-1] {
			out = append(out, k)
		}
	}
	return out
}
