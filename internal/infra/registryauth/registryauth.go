// SPDX-License-Identifier: Apache-2.0

// Package registryauth builds HTTP clients and containerd resolvers for
// authenticated, CA-trusted pulls from OCI Distribution registries.
//
// Registries that are not trusted with credentials (public registries) are
// reached through a separate anonymous client: it never presents the client
// certificate, Nexus never supplies credentials through it, and the only
// credential it sends is an anonymous Bearer token issued by the registry's
// token realm.
//
// Registry credentials (Authorization headers) and the mTLS client
// certificate are pinned to explicitly trusted origins (scheme, host and
// port, matched exactly — no subdomain or sibling matching). Every other
// origin, such as the presigned object-storage URL a registry redirects a
// blob GET to, is reached through a separate credential-free transport that
// never presents the client certificate and never carries Authorization,
// Proxy-Authorization or Cookie headers.
package registryauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	dockerconfig "github.com/containerd/containerd/v2/core/remotes/docker/config"
	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// Config selects the trust bundle, credentials and trusted origins.
// The zero value yields anonymous pulls with the system trust store, where
// no origin is trusted with credentials.
type Config struct {
	// CAFile is a PEM bundle appended to the system roots for every origin.
	CAFile string
	// AuthFile is a Docker/Podman style auth.json ({"auths": {...}}).
	AuthFile string
	// CertFile/KeyFile are the client mTLS identity, reloaded from disk when
	// they change. Presented only to trusted origins.
	CertFile string
	KeyFile  string
	// TrustedOrigins are the registry origins and token realms that may
	// receive credentials: "host[:port]" (https assumed) or "scheme://host[:port]".
	// Hosts named in AuthFile are trusted as https origins too.
	TrustedOrigins []string
	// HostsDir is an optional containerd certs.d style directory
	// (<dir>/<host>/hosts.toml, ca.crt). When set it configures containerd
	// hosts (mirrors, per-registry CA) instead of the default registry hosts.
	HostsDir string
	// Credentials are static per-host credentials (host[:port]), merged over
	// AuthFile entries; their hosts are trusted as https origins.
	Credentials map[string]UserPass
}

// UserPass is a registry username and password (or, with an empty username,
// an identity/refresh token).
type UserPass struct {
	Username string
	Password string
}

// Enabled reports whether any registry trust or auth setting is configured.
func (c Config) Enabled() bool {
	return c.CAFile != "" || c.AuthFile != "" || c.CertFile != "" || len(c.TrustedOrigins) > 0 || c.HostsDir != "" || len(c.Credentials) > 0
}

type credential struct {
	username, password string
}

// Auth is the configured registry trust and credential set.
type Auth struct {
	cfg      Config
	roots    *x509.CertPool
	certs    *auth.ClientCertSource
	creds    map[string]credential // keyed by normalized https origin
	trusted  map[string]bool       // keyed by normalized origin
	credRT   http.RoundTripper
	storeRT  http.RoundTripper
	plainLAN func(string) (bool, error)
}

// New loads the trust bundle, auth file and client certificate.
func New(cfg Config) (*Auth, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read registry CA bundle: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("registry CA bundle %s: no PEM certificates", cfg.CAFile)
		}
	}
	a := &Auth{cfg: cfg, roots: roots, creds: map[string]credential{}, trusted: map[string]bool{}, plainLAN: docker.MatchLocalhost}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("registry client certificate needs both cert and key files")
		}
		src, err := auth.NewClientCertSource(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load registry client certificate: %w", err)
		}
		a.certs = src
	}
	if cfg.AuthFile != "" {
		creds, err := loadAuthFile(cfg.AuthFile)
		if err != nil {
			return nil, err
		}
		for host, c := range creds {
			o := normalizeOrigin("https", host)
			a.creds[o] = c
			a.trusted[o] = true
		}
	}
	for host, c := range cfg.Credentials {
		o := normalizeOrigin("https", host)
		a.creds[o] = credential{username: c.Username, password: c.Password}
		a.trusted[o] = true
	}
	for _, o := range cfg.TrustedOrigins {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		scheme, host := "https", o
		if u, err := url.Parse(o); err == nil && u.Scheme != "" && u.Host != "" {
			scheme, host = u.Scheme, u.Host
		}
		a.trusted[normalizeOrigin(scheme, host)] = true
	}
	a.credRT = a.newTransport(true)
	a.storeRT = a.newTransport(false)
	return a, nil
}

func (a *Auth) newTransport(withClientCert bool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: a.roots}
	if withClientCert && a.certs != nil {
		tc.GetClientCertificate = a.certs.GetClientCertificate
	}
	t.TLSClientConfig = tc
	return t
}

// normalizeOrigin returns scheme://host:port with the default port explicit.
func normalizeOrigin(scheme, hostport string) string {
	scheme = strings.ToLower(scheme)
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = ""
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if port == "" {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func originOf(u *url.URL) string { return normalizeOrigin(u.Scheme, u.Host) }

// Trusted reports whether u's origin may receive credentials.
func (a *Auth) Trusted(u *url.URL) bool { return a != nil && a.trusted[originOf(u)] }

// TrustedHost reports whether the registry host (as in an image reference)
// is a trusted https origin.
func (a *Auth) TrustedHost(host string) bool {
	return a != nil && a.trusted[normalizeOrigin("https", host)]
}

// ErrUntrustedOrigin refuses a direct credentialed request to an origin
// that is not trusted with credentials.
var ErrUntrustedOrigin = errors.New("refusing to send registry credentials to an untrusted origin")

// RoundTrip routes trusted origins through the credentialed transport and
// redirects to every other origin through the credential-free storage
// transport with credential headers removed. A direct (non-redirect)
// request carrying credentials to an untrusted origin — such as a token
// fetch from a WWW-Authenticate realm that is not a trusted origin — fails
// closed without contacting that origin.
func (a *Auth) RoundTrip(req *http.Request) (*http.Response, error) {
	if a.Trusted(req.URL) {
		return a.credRT.RoundTrip(req)
	}
	if hasCredentialHeaders(req.Header) {
		if req.Response == nil {
			return nil, fmt.Errorf("%w %s (add it to the trusted registry origins)", ErrUntrustedOrigin, originOf(req.URL))
		}
		req = req.Clone(req.Context())
		stripCredentialHeaders(req.Header)
	}
	return a.storeRT.RoundTrip(req)
}

var credentialHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie"}

func hasCredentialHeaders(h http.Header) bool {
	for _, k := range credentialHeaders {
		if _, ok := h[k]; ok {
			return true
		}
	}
	return false
}

func stripCredentialHeaders(h http.Header) {
	for _, k := range credentialHeaders {
		h.Del(k)
	}
}

// CheckRedirect strips credentials on any origin change — also between two
// trusted origins, so registry A's credentials never reach registry B (Go's
// default keeps Authorization for subdomains) — and refuses a redirect off
// an HTTPS origin onto plain HTTP elsewhere.
func (a *Auth) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	prev := via[len(via)-1]
	if originOf(req.URL) != originOf(prev.URL) {
		if req.URL.Scheme != "https" && prev.URL.Scheme == "https" {
			return fmt.Errorf("refusing redirect from %s to non-HTTPS origin %s", originOf(prev.URL), originOf(req.URL))
		}
		stripCredentialHeaders(req.Header)
	}
	return nil
}

// HTTPClient returns a client using the origin-pinned transports.
func (a *Auth) HTTPClient() *http.Client {
	return &http.Client{Transport: a, CheckRedirect: a.CheckRedirect}
}

// Credentials returns the configured credentials for a trusted registry host
// (host[:port]); untrusted hosts never get credentials.
func (a *Auth) Credentials(host string) (string, string, error) {
	if a == nil || !a.TrustedHost(host) {
		return "", "", nil
	}
	if c, ok := a.creds[normalizeOrigin("https", host)]; ok {
		return c.username, c.password, nil
	}
	return "", "", nil
}

// Resolver returns a containerd remotes resolver using the trust bundle,
// origin-pinned credentials and Bearer/Basic token exchange. Registry hosts
// trusted with credentials use HTTPClient and the configured credentials;
// every other (public) registry host uses AnonymousHTTPClient with no
// credentials, so an anonymous Bearer token challenge (401 WWW-Authenticate:
// Bearer realm=...) can complete without trusting the host.
func (a *Auth) Resolver(ctx context.Context) remotes.Resolver {
	hc := a.HTTPClient()
	anon := a.AnonymousHTTPClient()
	anonAuthorizer := docker.NewDockerAuthorizer(
		docker.WithAuthClient(anon),
		docker.WithAuthCreds(nil),
	)
	var hosts docker.RegistryHosts
	if a.cfg.HostsDir != "" {
		hostDir := dockerconfig.HostDirFromRoot(a.cfg.HostsDir)
		defaultTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: a.roots}
		trusted := dockerconfig.ConfigureHosts(ctx, dockerconfig.HostOptions{
			HostDir:     hostDir,
			Credentials: a.Credentials,
			DefaultTLS:  defaultTLS,
			UpdateClient: func(c *http.Client) error {
				// Per-registry hosts.toml transports (ca.crt, client certs)
				// stay in use for the registry origin; any other origin
				// (redirect targets) goes through the credential-free
				// storage transport.
				c.Transport = &pinned{auth: a, registry: c.Transport}
				c.CheckRedirect = a.CheckRedirect
				return nil
			},
			AuthorizerOpts: []docker.AuthorizerOpt{docker.WithAuthClient(hc)},
		})
		hosts = func(host string) ([]docker.RegistryHost, error) {
			if a.TrustedHost(host) {
				return trusted(host)
			}
			dir, err := hostDir(host)
			if err != nil && !errdefs.IsNotFound(err) {
				return nil, err
			}
			configured := dir != ""
			rhosts, err := dockerconfig.ConfigureHosts(ctx, dockerconfig.HostOptions{
				HostDir:    hostDir,
				DefaultTLS: defaultTLS,
				UpdateClient: func(c *http.Client) error {
					// An untrusted host without a hosts.toml uses the
					// credential-free storage transport; one an operator
					// configured keeps its hosts.toml transport for
					// direct requests. Either way only anonymous Bearer
					// tokens may be sent and redirects to another origin
					// are credential-free.
					base := a.storeRT
					if configured {
						base = c.Transport
					}
					c.Transport = &anonymous{auth: a, base: base}
					c.CheckRedirect = a.CheckRedirect
					return nil
				},
			})(host)
			if err != nil {
				return nil, err
			}
			// Token fetches (to whatever realm the registry names) always
			// go through the anonymous client with no credentials, never a
			// hosts.toml transport that may present a client certificate.
			for i := range rhosts {
				rhosts[i].Authorizer = anonAuthorizer
			}
			return rhosts, nil
		}
	} else {
		trusted := docker.ConfigureDefaultRegistries(
			docker.WithClient(hc),
			docker.WithAuthorizer(docker.NewDockerAuthorizer(
				docker.WithAuthClient(hc),
				docker.WithAuthCreds(a.Credentials),
			)),
			docker.WithPlainHTTP(a.plainLAN),
		)
		public := docker.ConfigureDefaultRegistries(
			docker.WithClient(anon),
			docker.WithAuthorizer(anonAuthorizer),
			docker.WithPlainHTTP(a.plainLAN),
		)
		hosts = func(host string) ([]docker.RegistryHost, error) {
			if a.TrustedHost(host) {
				return trusted(host)
			}
			return public(host)
		}
	}
	return docker.NewResolver(docker.ResolverOptions{Hosts: hosts})
}

// AnonymousHTTPClient returns a client for registries that are not trusted
// with credentials (public registries). It never presents the client
// certificate and Nexus never supplies credentials through it; the only
// credential it carries is an anonymous Bearer token a public registry's
// token realm issued. Basic credentials, Proxy-Authorization and Cookie
// headers fail closed with ErrUntrustedOrigin, and redirects to another
// origin are credential-free (CheckRedirect).
func (a *Auth) AnonymousHTTPClient() *http.Client {
	return &http.Client{Transport: &anonymous{auth: a, base: a.storeRT}, CheckRedirect: a.CheckRedirect}
}

// anonymous is the transport behind AnonymousHTTPClient.
type anonymous struct {
	auth *Auth
	base http.RoundTripper
}

func (t *anonymous) RoundTrip(req *http.Request) (*http.Response, error) {
	if !anonymousHeaders(req.Header) {
		return nil, fmt.Errorf("%w %s (only anonymous Bearer tokens may be sent to it)", ErrUntrustedOrigin, originOf(req.URL))
	}
	// A redirect off the origin of the request that was redirected goes
	// through the credential-free storage transport, never base.
	if req.Response != nil && req.Response.Request != nil && originOf(req.Response.Request.URL) != originOf(req.URL) {
		return t.auth.storeRT.RoundTrip(req)
	}
	return t.base.RoundTrip(req)
}

// anonymousHeaders reports whether h carries no credentials other than a
// single Bearer Authorization header.
func anonymousHeaders(h http.Header) bool {
	if _, ok := h["Proxy-Authorization"]; ok {
		return false
	}
	if _, ok := h["Cookie"]; ok {
		return false
	}
	v, ok := h["Authorization"]
	if !ok {
		return true
	}
	if len(v) != 1 {
		return false
	}
	scheme, token, found := strings.Cut(strings.TrimSpace(v[0]), " ")
	return found && strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(token) != ""
}

// pinned keeps a hosts.toml-configured transport for the configured registry
// hosts and sends every other redirect target through the credential-free storage transport.
type pinned struct {
	auth     *Auth
	registry http.RoundTripper
}

func (p *pinned) RoundTrip(req *http.Request) (*http.Response, error) {
	// A request with no redirect response is the resolver talking to a host
	// configured in hosts.toml; a redirect target is trusted only when it
	// stays on the same origin or is an explicitly trusted origin.
	direct := req.Response == nil || req.Response.Request == nil
	sameOrigin := !direct && originOf(req.Response.Request.URL) == originOf(req.URL)
	if direct || sameOrigin || p.auth.Trusted(req.URL) {
		if p.registry != nil {
			return p.registry.RoundTrip(req)
		}
		return p.auth.credRT.RoundTrip(req)
	}
	return p.auth.RoundTrip(req)
}

// PrivateImage reports whether the image reference comes from a registry
// trusted with credentials, so it may be private: a copy in a node's image
// cache must not let a caller outside its image scope run it. It implements
// domain.ImagePullAuthorizer.
func (a *Auth) PrivateImage(ref string) bool {
	return a != nil && a.TrustedHost(RegistryHost(ref))
}

// authFile is the Docker/Podman auth.json shape.
type authFile struct {
	Auths map[string]struct {
		Auth          string `json:"auth"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		IdentityToken string `json:"identitytoken"`
	} `json:"auths"`
}

func loadAuthFile(path string) (map[string]credential, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read registry auth file: %w", err)
	}
	var f authFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse registry auth file %s: %w", path, err)
	}
	out := make(map[string]credential, len(f.Auths))
	for key, e := range f.Auths {
		host := key
		if u, err := url.Parse(key); err == nil && u.Host != "" {
			host = u.Host
		}
		host = strings.ToLower(strings.TrimSuffix(host, "/"))
		c := credential{username: e.Username, password: e.Password}
		if e.Auth != "" {
			raw, err := base64.StdEncoding.DecodeString(e.Auth)
			if err != nil {
				return nil, fmt.Errorf("registry auth file %s: entry %q: bad auth encoding", path, host)
			}
			u, p, ok := strings.Cut(string(raw), ":")
			if !ok {
				return nil, fmt.Errorf("registry auth file %s: entry %q: auth is not user:password", path, host)
			}
			c = credential{username: u, password: p}
		}
		if e.IdentityToken != "" {
			// containerd treats an empty username as a refresh token.
			c = credential{password: e.IdentityToken}
		}
		out[host] = c
	}
	return out, nil
}

// RegistryHost returns the registry host of an image reference
// ("docker.io" for unqualified names).
func RegistryHost(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || (!strings.ContainsAny(first, ".:") && first != "localhost") {
		return "docker.io"
	}
	return first
}

// DefaultResolveTimeout bounds a warm-cache authorization manifest check.
const DefaultResolveTimeout = 30 * time.Second
