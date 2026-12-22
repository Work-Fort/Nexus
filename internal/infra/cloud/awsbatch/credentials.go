// SPDX-License-Identifier: Apache-2.0

package awsbatch

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// maxProfileChain bounds how many source_profile hops HelperConfig follows.
const maxProfileChain = 8

// HelperConfig builds an aws.Config whose credentials come only from a
// credential helper: the named profile's credential_process, or a role_arn
// assumed with credentials from its source_profile chain, which must end in a
// credential_process. It reads exactly one config file and nothing else: no
// environment variables (AWS_ACCESS_KEY_ID, AWS_PROFILE, ...), no shared
// credentials file and no instance metadata service, so static keys are never
// picked up. A profile that holds static keys or uses credential_source,
// sso_*, web_identity_token_file or mfa_serial is refused.
func HelperConfig(file, profile, region string) (aws.Config, error) {
	if region == "" {
		return aws.Config{}, errors.New("aws credentials: region is required")
	}
	sections, err := readProfiles(file)
	if err != nil {
		return aws.Config{}, err
	}
	provider, err := helperProvider(sections, profile, region, 0)
	if err != nil {
		return aws.Config{}, err
	}
	return aws.Config{Region: region, Credentials: aws.NewCredentialsCache(provider)}, nil
}

// readProfiles parses an AWS config file into profile sections ("[default]"
// and "[profile name]"); other section kinds (sso-session, services) are kept
// under their full header and never resolve as a profile.
func readProfiles(file string) (map[string]map[string]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("aws credentials: %w", err)
	}
	defer f.Close()
	sections := map[string]map[string]string{}
	cur := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "["):
			head := strings.TrimSpace(strings.Trim(line, "[]"))
			if name, ok := strings.CutPrefix(head, "profile "); ok {
				head = strings.TrimSpace(name)
			} else if head != "default" {
				head = "[" + head + "]"
			}
			cur = head
			if sections[cur] == nil {
				sections[cur] = map[string]string{}
			}
		case cur != "":
			k, v, _ := strings.Cut(line, "=")
			sections[cur][strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("aws credentials: read %s: %w", file, err)
	}
	return sections, nil
}

// refusedKeys are profile settings whose credentials do not come from a
// credential helper.
var refusedKeys = []string{
	"aws_access_key_id", "aws_secret_access_key", "aws_session_token",
	"credential_source", "web_identity_token_file", "mfa_serial",
}

// CheckHelperProfile reports whether profile in file resolves to helper-only
// credentials, without running the helper.
func CheckHelperProfile(file, profile string) error {
	sections, err := readProfiles(file)
	if err != nil {
		return err
	}
	_, err = helperProvider(sections, profile, "check", 0)
	return err
}

func helperProvider(sections map[string]map[string]string, p, region string, depth int) (aws.CredentialsProvider, error) {
	if depth >= maxProfileChain {
		return nil, errors.New("aws credentials: source_profile chain too long")
	}
	s, ok := sections[p]
	if !ok {
		return nil, fmt.Errorf("aws credentials: profile %q not found in the config file", p)
	}
	for _, k := range refusedKeys {
		if _, bad := s[k]; bad {
			return nil, fmt.Errorf("aws credentials: profile %q sets %s: only credential helpers are accepted", p, k)
		}
	}
	for k := range s {
		if strings.HasPrefix(k, "sso_") {
			return nil, fmt.Errorf("aws credentials: profile %q sets %s: only credential helpers are accepted", p, k)
		}
	}
	process := s["credential_process"]
	role, source := s["role_arn"], s["source_profile"]
	if role == "" {
		if source != "" {
			return nil, fmt.Errorf("aws credentials: profile %q has source_profile but no role_arn", p)
		}
		if process == "" {
			return nil, fmt.Errorf("aws credentials: profile %q has no credential_process", p)
		}
		return processcreds.NewProvider(process), nil
	}
	if source == "" {
		return nil, fmt.Errorf("aws credentials: profile %q has role_arn but no source_profile", p)
	}
	var base aws.CredentialsProvider
	if source == p {
		// A profile may source its own credential_process for the role.
		if process == "" {
			return nil, fmt.Errorf("aws credentials: profile %q sources itself but has no credential_process", p)
		}
		base = processcreds.NewProvider(process)
	} else {
		if process != "" {
			return nil, fmt.Errorf("aws credentials: profile %q sets both credential_process and source_profile", p)
		}
		var err error
		if base, err = helperProvider(sections, source, region, depth+1); err != nil {
			return nil, err
		}
	}
	var duration time.Duration
	if v := s["duration_seconds"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("aws credentials: profile %q: bad duration_seconds %q", p, v)
		}
		duration = time.Duration(n) * time.Second
	}
	client := sts.New(sts.Options{Region: region, Credentials: aws.NewCredentialsCache(base)})
	return stscreds.NewAssumeRoleProvider(client, role, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = s["role_session_name"]
		o.Duration = duration
		if v := s["external_id"]; v != "" {
			o.ExternalID = aws.String(v)
		}
	}), nil
}
