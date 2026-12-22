// SPDX-License-Identifier: Apache-2.0
package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeSelfSigned writes a self-signed certificate and its key into dir as name.crt/name.key.
func writeSelfSigned(t *testing.T, dir, name string) (certFile, keyFile string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func bundleTLSDoc(block string) string {
	return strings.Replace(buildDoc, "  slots: 2\n", "  slots: 2\n  combine_bundle_url: https://combine.example.org/api/v1\n"+block, 1)
}

func TestCombineBundleTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeSelfSigned(t, dir, "uploader")
	other, otherKey := writeSelfSigned(t, dir, "other")
	ca, _ := writeSelfSigned(t, dir, "ca")
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = otherKey

	t.Run("valid, ca defaults to system roots without mTLS", func(t *testing.T) {
		c := validCfg(load(t, bundleTLSDoc("  combine_bundle_tls: {cert_file: "+cert+", key_file: "+key+"}\n")))
		if err := c.Validate("config.yaml"); err != nil {
			t.Fatal(err)
		}
		gc, gk, gca, ok := c.CombineBundleTLSFiles()
		if !ok || gc != cert || gk != key || gca != "" {
			t.Fatalf("files: %q %q %q %v", gc, gk, gca, ok)
		}
	})
	t.Run("ca defaults to auth.mtls.ca_file when mTLS is on", func(t *testing.T) {
		c := validCfg(load(t, bundleTLSDoc("  combine_bundle_tls: {cert_file: "+cert+", key_file: "+key+"}\n")))
		c.Auth = &AuthConfig{MTLS: &AuthMTLSConfig{Enabled: true, CAFile: ca, CertFile: other, KeyFile: otherKey}}
		if _, _, gca, _ := c.CombineBundleTLSFiles(); gca != ca {
			t.Fatalf("ca: %q", gca)
		}
		c.Builds.CombineBundleTLS.CAFile = cert
		if _, _, gca, _ := c.CombineBundleTLSFiles(); gca != cert {
			t.Fatalf("explicit ca: %q", gca)
		}
	})
	t.Run("absent", func(t *testing.T) {
		if _, _, _, ok := validCfg(load(t, buildDoc)).CombineBundleTLSFiles(); ok {
			t.Fatal("absent block reported")
		}
	})
	for name, tc := range map[string]struct{ block, want string }{
		"empty":        {"  combine_bundle_tls: {ca_file: " + ca + "}\n", "builds.combine_bundle_tls: cert_file and key_file are required"},
		"cert only":    {"  combine_bundle_tls: {cert_file: " + cert + "}\n", "builds.combine_bundle_tls.key_file"},
		"key only":     {"  combine_bundle_tls: {key_file: " + key + "}\n", "builds.combine_bundle_tls.cert_file"},
		"missing cert": {"  combine_bundle_tls: {cert_file: " + filepath.Join(dir, "nope.crt") + ", key_file: " + key + "}\n", "builds.combine_bundle_tls.cert_file"},
		"missing key":  {"  combine_bundle_tls: {cert_file: " + cert + ", key_file: " + filepath.Join(dir, "nope.key") + "}\n", "builds.combine_bundle_tls.key_file"},
		"mismatch":     {"  combine_bundle_tls: {cert_file: " + other + ", key_file: " + key + "}\n", "builds.combine_bundle_tls: cert_file and key_file"},
		"bad ca":       {"  combine_bundle_tls: {cert_file: " + cert + ", key_file: " + key + ", ca_file: " + junk + "}\n", "builds.combine_bundle_tls.ca_file"},
		"missing ca":   {"  combine_bundle_tls: {cert_file: " + cert + ", key_file: " + key + ", ca_file: " + filepath.Join(dir, "nope.pem") + "}\n", "builds.combine_bundle_tls.ca_file"},
	} {
		t.Run(name, func(t *testing.T) {
			err := validCfg(load(t, bundleTLSDoc(tc.block))).Validate("config.yaml")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}
