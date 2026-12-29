// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ServiceClientTLS builds the client TLS configuration for this node's service identity (the
// authz block's ca_file, cert_file and key_file) when it calls an external service such as
// Hive. It returns nil, nil when none of the three files is given. The client certificate is
// reloaded from disk when renewed, so a long-running daemon never presents an expired one.
func ServiceClientTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	cert, key, ca := strings.TrimSpace(certFile), strings.TrimSpace(keyFile), strings.TrimSpace(caFile)
	if cert == "" && key == "" && ca == "" {
		return nil, nil
	}
	if (cert == "") != (key == "") {
		return nil, errors.New("cert_file and key_file must be given together")
	}
	out := &tls.Config{MinVersion: tls.VersionTLS12}
	if cert != "" {
		src, err := NewClientCertSource(cert, key)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		out.GetClientCertificate = src.GetClientCertificate
	}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file holds no certificate")
		}
		out.RootCAs = pool
	}
	return out, nil
}
