// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// VerifyNoUplinks checks, for the namespace seen at procRoot, that the only
// interface is loopback and that no IPv4/IPv6 route uses a non-loopback
// device.
func VerifyNoUplinks(procRoot string) error {
	ifaces, err := readInterfaces(filepath.Join(procRoot, "net", "dev"))
	if err != nil {
		return err
	}
	for _, i := range ifaces {
		if i != "lo" {
			return fmt.Errorf("%w: interface %q present", ErrRefused, i)
		}
	}
	if err := checkRoutes(filepath.Join(procRoot, "net", "route"), 0, true); err != nil {
		return err
	}
	return checkRoutes(filepath.Join(procRoot, "net", "ipv6_route"), 9, false)
}

func readInterfaces(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for n := 0; sc.Scan(); n++ {
		if n < 2 {
			continue // two header lines
		}
		name, _, ok := strings.Cut(sc.Text(), ":")
		if ok {
			out = append(out, strings.TrimSpace(name))
		}
	}
	return out, sc.Err()
}

// checkRoutes fails on any route whose device column (devCol) is not lo.
func checkRoutes(path string, devCol int, header bool) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // IPv6 disabled: no IPv6 routes
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first && header {
			first = false
			continue
		}
		cols := strings.Fields(sc.Text())
		if len(cols) <= devCol {
			continue
		}
		if dev := cols[devCol]; dev != "lo" {
			return fmt.Errorf("%w: route via %q in %s", ErrRefused, dev, filepath.Base(path))
		}
	}
	return sc.Err()
}
