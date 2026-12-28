// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Work-Fort/Nexus/internal/domain"
	"time"
)

// AuthMethodDevicePeer is the auth method of a node authenticated by its
// dedicated remote-device peer certificate. It names a node (DevicePeerID) and
// grants nothing but the /v1/peer/remote-devices/ routes.
const AuthMethodDevicePeer = domain.AuthMethodDevicePeer

// DevicePeerRoutePrefix is the only path prefix a device-peer principal may use.
const DevicePeerRoutePrefix = "/v1/peer/remote-devices/"

// DevicePeerConfig is the dedicated per-node mTLS identity map for remote-device
// peer RPCs: client certificates issued by Roots with exactly one DNS SAN map
// one-to-one to a node ID.
type DevicePeerConfig struct {
	Enabled bool
	// Roots verifies inbound device-peer client certificates (remote_device_peers.ca_file).
	Roots *x509.CertPool
	// SANToNode maps a normalized DNS SAN (lowercase, no trailing dot) to its node ID.
	SANToNode map[string]string
	// SANSuffix is auth.mtls.san_suffix: a certificate naming it is an agent, never a device peer.
	SANSuffix string
	// NodeToSPKIs maps a node ID to its 1 or 2 allowed leaf SPKI SHA-256 pins
	// (lowercase hex). A node with no pins is refused (never CA-only).
	NodeToSPKIs map[string][]string
}

// CertSPKISHA256 returns the lowercase hex SHA-256 of leaf's DER SubjectPublicKeyInfo.
func CertSPKISHA256(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// ValidSPKIPin reports whether pin is exactly 64 lowercase hex characters.
func ValidSPKIPin(pin string) bool {
	if len(pin) != 64 {
		return false
	}
	for i := 0; i < len(pin); i++ {
		c := pin[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// MatchSPKIPin reports whether leaf's SPKI SHA-256 equals one of pins. It
// fails closed unless pins holds 1 or 2 valid pins.
func MatchSPKIPin(leaf *x509.Certificate, pins []string) bool {
	if leaf == nil || len(pins) < 1 || len(pins) > 2 {
		return false
	}
	got := []byte(CertSPKISHA256(leaf))
	ok := 0
	for _, p := range pins {
		if !ValidSPKIPin(p) {
			return false
		}
		ok |= subtle.ConstantTimeCompare(got, []byte(p))
	}
	return ok == 1
}

// ClientAuthOnlyEKU reports whether leaf's Extended Key Usage is exactly
// clientAuth: no serverAuth, any or unknown usages.
func ClientAuthOnlyEKU(leaf *x509.Certificate) error {
	if leaf == nil || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 {
		return errors.New("device-peer certificate Extended Key Usage must be clientAuth only")
	}
	return nil
}

// NormalizeDNSName lowercases name and strips one trailing dot.
func NormalizeDNSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// ValidDevicePeerDNSName reports whether name is an exact DNS name usable as a
// device-peer SAN: no wildcard, space, slash, port or empty label.
func ValidDevicePeerDNSName(name string) bool {
	n := NormalizeDNSName(name)
	if n == "" || len(n) > 253 || strings.ContainsAny(n, "* /:\\@?#\t") {
		return false
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// MatchesSANSuffix reports whether name equals or ends in the agent SAN suffix.
func MatchesSANSuffix(name, sanSuffix string) bool {
	suffix := normalizeSANSuffix(sanSuffix)
	if suffix == "" {
		return false
	}
	n := NormalizeDNSName(name)
	return n == suffix[1:] || strings.HasSuffix(n, suffix)
}

// singleDNSSAN returns the only DNS SAN of leaf (normalized) when leaf carries
// exactly one DNS SAN and no IP, URI or email SAN.
func singleDNSSAN(leaf *x509.Certificate) (string, error) {
	if len(leaf.DNSNames) != 1 {
		return "", fmt.Errorf("device-peer certificate must carry exactly one DNS SAN, has %d", len(leaf.DNSNames))
	}
	if len(leaf.IPAddresses) > 0 || len(leaf.URIs) > 0 || len(leaf.EmailAddresses) > 0 {
		return "", errors.New("device-peer certificate must not carry IP, URI or email SANs")
	}
	name := leaf.DNSNames[0]
	if !ValidDevicePeerDNSName(name) {
		return "", fmt.Errorf("device-peer certificate DNS SAN %q is not an exact DNS name", name)
	}
	return NormalizeDNSName(name), nil
}

// VerifyDevicePeerChain verifies leaf (with intermediates) against roots for client auth at now.
func VerifyDevicePeerChain(leaf *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	if roots == nil {
		return errors.New("no device-peer CA configured")
	}
	inter := x509.NewCertPool()
	for _, c := range intermediates {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

// devicePeerOutcome classifies a request's client certificate for device-peer auth.
type devicePeerOutcome int

const (
	devicePeerNone     devicePeerOutcome = iota // not a device-peer candidate: other auth may proceed
	devicePeerOK                                // authenticated device peer
	devicePeerRejected                          // a device-peer candidate that failed: no fallthrough
)

// authenticateDevicePeer checks r's client certificate against cfg. A
// certificate naming the agent suffix is never a device peer. A certificate
// that chains to the device-peer CA, or that carries a mapped device-peer DNS
// SAN from any CA, is a device-peer candidate: it authenticates as the mapped
// node or is rejected outright (it never falls through to cluster:peers or the
// peer token).
func authenticateDevicePeer(cfg DevicePeerConfig, r *http.Request) (Principal, devicePeerOutcome) {
	if !cfg.Enabled || r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return Principal{}, devicePeerNone
	}
	leaf := r.TLS.PeerCertificates[0]
	if suffix := normalizeSANSuffix(cfg.SANSuffix); suffix != "" {
		for _, name := range append(append([]string(nil), leaf.DNSNames...), leaf.Subject.CommonName) {
			if MatchesSANSuffix(name, cfg.SANSuffix) {
				return Principal{}, devicePeerNone
			}
		}
	}
	chainErr := VerifyDevicePeerChain(leaf, r.TLS.PeerCertificates[1:], cfg.Roots, time.Now())
	mapped := false
	for _, name := range append(append([]string(nil), leaf.DNSNames...), leaf.Subject.CommonName) {
		if _, ok := cfg.SANToNode[NormalizeDNSName(name)]; ok {
			mapped = true
			break
		}
	}
	if chainErr != nil {
		if mapped {
			return Principal{}, devicePeerRejected
		}
		return Principal{}, devicePeerNone
	}
	san, err := singleDNSSAN(leaf)
	if err != nil {
		return Principal{}, devicePeerRejected
	}
	node, ok := cfg.SANToNode[san]
	if !ok || strings.TrimSpace(node) == "" {
		return Principal{}, devicePeerRejected
	}
	if ClientAuthOnlyEKU(leaf) != nil || !MatchSPKIPin(leaf, cfg.NodeToSPKIs[node]) {
		return Principal{}, devicePeerRejected
	}
	return Principal{AuthMethod: AuthMethodDevicePeer, DevicePeerID: node}, devicePeerOK
}

// IsDevicePeerRoute reports whether reqPath (cleaned) is under the device-peer route prefix.
func IsDevicePeerRoute(reqPath string) bool {
	return strings.HasPrefix(path.Clean("/"+reqPath), DevicePeerRoutePrefix)
}

// DevicePeerIdentityConfig configures this node's own device-peer client identity.
type DevicePeerIdentityConfig struct {
	CertFile string
	KeyFile  string
	// Roots is remote_device_peers.ca_file: the local certificate must chain to it.
	Roots *x509.CertPool
	// DNSSAN is this node's configured dns_san.
	DNSSAN string
	// AllowedSPKISHA256 are this node's 1 or 2 pinned leaf SPKI SHA-256 digests.
	AllowedSPKISHA256 []string
	// ForbiddenCertFiles are other credentials (server, authz, enrollment
	// certificates) whose public keys the device-peer certificate must not reuse.
	// Unreadable or missing files are skipped.
	ForbiddenCertFiles []string
}

// DevicePeerIdentity serves this node's validated device-peer client
// certificate, reloading it when the files change and dropping the cached
// certificate when a reload fails validation (fail closed: a bad pair is never
// served).
type DevicePeerIdentity struct {
	cfg     DevicePeerIdentityConfig
	mu      sync.Mutex
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
	lastErr error
	// gen changes whenever the served certificate is replaced or dropped, so
	// outbound transports can close connections made with the old key.
	gen atomic.Uint64
}

// NewDevicePeerIdentity loads and validates the local device-peer identity.
func NewDevicePeerIdentity(cfg DevicePeerIdentityConfig) (*DevicePeerIdentity, error) {
	id := &DevicePeerIdentity{cfg: cfg}
	cert, cm, km, err := id.load()
	if err != nil {
		return nil, err
	}
	id.cert, id.certMod, id.keyMod = cert, cm, km
	return id, nil
}

func (id *DevicePeerIdentity) load() (*tls.Certificate, time.Time, time.Time, error) {
	cm, km := modTime(id.cfg.CertFile), modTime(id.cfg.KeyFile)
	pair, err := tls.LoadX509KeyPair(id.cfg.CertFile, id.cfg.KeyFile)
	if err != nil {
		return nil, cm, km, fmt.Errorf("remote_device_peers: load cert_file/key_file: %w", err)
	}
	if err := ValidateDevicePeerCertificate(&pair, id.cfg, time.Now()); err != nil {
		return nil, cm, km, err
	}
	return &pair, cm, km, nil
}

// ValidateDevicePeerCertificate checks a local device-peer key pair: it chains
// to cfg.Roots for client auth and is valid now, has a clientAuth-only EKU,
// carries exactly one DNS SAN equal to cfg.DNSSAN (no other SANs), has a public
// key pinned by cfg.AllowedSPKISHA256, and does not reuse the public key of any
// cfg.ForbiddenCertFiles certificate.
func ValidateDevicePeerCertificate(pair *tls.Certificate, cfg DevicePeerIdentityConfig, now time.Time) error {
	if pair == nil || len(pair.Certificate) == 0 {
		return errors.New("remote_device_peers: empty certificate")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("remote_device_peers: parse cert_file: %w", err)
	}
	var inter []*x509.Certificate
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter = append(inter, c)
		}
	}
	if err := VerifyDevicePeerChain(leaf, inter, cfg.Roots, now); err != nil {
		return fmt.Errorf("remote_device_peers: cert_file does not verify against ca_file for client auth: %w", err)
	}
	if err := ClientAuthOnlyEKU(leaf); err != nil {
		return fmt.Errorf("remote_device_peers: cert_file: %w", err)
	}
	san, err := singleDNSSAN(leaf)
	if err != nil {
		return fmt.Errorf("remote_device_peers: cert_file: %w", err)
	}
	if san != NormalizeDNSName(cfg.DNSSAN) {
		return fmt.Errorf("remote_device_peers: cert_file DNS SAN %q is not this node's dns_san %q", san, NormalizeDNSName(cfg.DNSSAN))
	}
	if !MatchSPKIPin(leaf, cfg.AllowedSPKISHA256) {
		return fmt.Errorf("remote_device_peers: cert_file public key (SPKI SHA-256 %s) is not pinned by this node's allowed_spki_sha256", CertSPKISHA256(leaf))
	}
	for _, f := range cfg.ForbiddenCertFiles {
		if strings.TrimSpace(f) == "" {
			continue
		}
		other, err := readLeafCert(f)
		if err != nil {
			continue
		}
		if bytes.Equal(other.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return fmt.Errorf("remote_device_peers: cert_file reuses the public key of %s", f)
		}
	}
	return nil
}

func readLeafCert(file string) (*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for rest := b; len(rest) > 0; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
	return nil, errors.New("no certificate")
}

func modTime(file string) time.Time {
	fi, err := os.Stat(file)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// current returns the served certificate, reloading it when the files changed.
func (id *DevicePeerIdentity) current() (*tls.Certificate, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	cm, km := modTime(id.cfg.CertFile), modTime(id.cfg.KeyFile)
	if !cm.Equal(id.certMod) || !km.Equal(id.keyMod) {
		cert, ncm, nkm, err := id.load()
		id.certMod, id.keyMod = ncm, nkm
		id.gen.Add(1)
		if err != nil {
			id.lastErr = err
			id.cert = nil // fail closed: never keep serving after a rejected rotation
		} else {
			id.cert, id.lastErr = cert, nil
		}
	}
	if id.cert == nil {
		if id.lastErr == nil {
			id.lastErr = errors.New("remote_device_peers: no valid device-peer certificate")
		}
		return nil, id.lastErr
	}
	// Re-check expiry, EKU, pin and key separation of the served pair on every use.
	if err := ValidateDevicePeerCertificate(id.cert, id.cfg, time.Now()); err != nil {
		return nil, err
	}
	return id.cert, nil
}

// GetClientCertificate serves the validated device-peer certificate.
func (id *DevicePeerIdentity) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return id.current()
}

// Generation changes every time the served certificate is reloaded or dropped.
func (id *DevicePeerIdentity) Generation() uint64 { return id.gen.Load() }

// Check reports whether a valid certificate is currently served.
func (id *DevicePeerIdentity) Check() error {
	_, err := id.current()
	return err
}

// SameFile reports whether two configured paths name the same file by cleaned path.
func SameFile(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if aa, err := filepath.Abs(ca); err == nil {
		ca = aa
	}
	if bb, err := filepath.Abs(cb); err == nil {
		cb = bb
	}
	return ca == cb
}
