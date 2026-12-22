// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

type fakeProbe struct{ answers, tokenless bool }

func (f fakeProbe) Answers(context.Context) (bool, bool) { return f.answers, f.tokenless }

type fakeOptions struct {
	opts     rootdomain.InstanceMetadataOptions
	readable bool
}

func (f fakeOptions) MetadataOptions(context.Context) (rootdomain.InstanceMetadataOptions, bool) {
	return f.opts, f.readable
}

func brokerConfig() *Config {
	c := &Config{}
	c.Cloud.Accounts = map[string]*CloudAccountConfig{"main": {Provider: "aws", Region: "r", CredentialsFile: "/x"}}
	return c
}

func TestCloudMetadataCheck(t *testing.T) {
	oldP, oldO := CloudMetadataProbe, CloudMetadataOptions
	t.Cleanup(func() { CloudMetadataProbe, CloudMetadataOptions = oldP, oldO })
	ctx := context.Background()

	CloudMetadataProbe = fakeProbe{}
	if got := (&Config{}).CloudMetadataCheck(ctx); got != nil {
		t.Fatalf("non-broker: %v", got)
	}
	cases := []struct {
		name  string
		probe fakeProbe
		opts  MetadataOptionsReader
		want  rootdomain.MetadataCheckStatus
	}{
		{"not an instance", fakeProbe{}, nil, rootdomain.MetadataCheckSkipped},
		{"unreadable", fakeProbe{answers: true}, nil, rootdomain.MetadataCheckWarning},
		{"hop limit 1", fakeProbe{answers: true}, fakeOptions{rootdomain.InstanceMetadataOptions{TokensRequired: true, HopLimit: 1}, true}, rootdomain.MetadataCheckOK},
		{"hop limit 2", fakeProbe{answers: true}, fakeOptions{rootdomain.InstanceMetadataOptions{TokensRequired: true, HopLimit: 2}, true}, rootdomain.MetadataCheckFailed},
		{"tokenless observed", fakeProbe{answers: true, tokenless: true}, fakeOptions{rootdomain.InstanceMetadataOptions{TokensRequired: true, HopLimit: 1}, true}, rootdomain.MetadataCheckFailed},
	}
	for _, tc := range cases {
		CloudMetadataProbe, CloudMetadataOptions = tc.probe, tc.opts
		got := brokerConfig().CloudMetadataCheck(ctx)
		if len(got) != 1 || got[0].Status != tc.want {
			t.Fatalf("%s: %+v", tc.name, got)
		}
		lines := MetadataCheckLines(got)
		flagged := strings.HasPrefix(lines[0], "warning: ") || strings.HasPrefix(lines[0], "error: ")
		if flagged != (tc.want == rootdomain.MetadataCheckFailed || tc.want == rootdomain.MetadataCheckWarning) {
			t.Fatalf("%s: line %q", tc.name, lines[0])
		}
		if tc.want == rootdomain.MetadataCheckFailed && got[0].Required && !strings.HasPrefix(lines[0], "error: ") {
			t.Fatalf("%s: failed required item is not an error: %q", tc.name, lines[0])
		}
	}
}

func TestHTTPMetadataProbe(t *testing.T) {
	tokenless := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			_, _ = w.Write([]byte("tok"))
		case r.Method == http.MethodGet && r.URL.Path == "/latest/meta-data/" && tokenless:
			_, _ = w.Write([]byte("ami-id"))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	p := httpMetadataProbe{base: srv.URL, timeout: time.Second}
	if a, tl := p.Answers(context.Background()); !a || tl {
		t.Fatalf("token-only: answers=%v tokenless=%v", a, tl)
	}
	tokenless = true
	if a, tl := p.Answers(context.Background()); !a || !tl {
		t.Fatalf("tokenless: answers=%v tokenless=%v", a, tl)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if a, _ := p.Answers(ctx); a {
		t.Fatal("cancelled context answered")
	}
}

func TestMetadataBlockLiveCheck(t *testing.T) {
	ctx := context.Background()
	if r := MetadataBlockLiveCheck(ctx, nil); r.Status != rootdomain.MetadataCheckFailed || !r.Required {
		t.Fatalf("no helper: %+v", r)
	}
	if r := MetadataBlockLiveCheck(ctx, func(context.Context) ([]string, error) { return nil, errors.New("boom") }); r.Status != rootdomain.MetadataCheckFailed {
		t.Fatalf("read error: %+v", r)
	}
	if r := MetadataBlockLiveCheck(ctx, func(context.Context) ([]string, error) { return []string{"169.254.169.254"}, nil }); r.Status != rootdomain.MetadataCheckFailed {
		t.Fatalf("partial block: %+v", r)
	}
	all := append([]string(nil), rootdomain.DefaultMetadataAddresses...)
	r := MetadataBlockLiveCheck(ctx, func(context.Context) ([]string, error) { return all, nil })
	if r.Status != rootdomain.MetadataCheckOK {
		t.Fatalf("full block: %+v", r)
	}
	if lines := MetadataCheckLines([]rootdomain.MetadataCheckResult{MetadataBlockLiveCheck(ctx, nil)}); !strings.HasPrefix(lines[0], "error: ") {
		t.Fatalf("missing block is not an error: %q", lines[0])
	}
}
