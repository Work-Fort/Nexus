// SPDX-License-Identifier: Apache-2.0
package domain

import "strings"

// ParseCDIDevice parses a qualified CNCF CDI device name (<vendor>/<class>=<device>).
// It returns vendor, class, device, and true when name is a valid CDI identifier.
func ParseCDIDevice(name string) (vendor, class, device string, ok bool) {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, " \t\r\n:") {
		return "", "", "", false
	}
	eq := strings.IndexByte(name, '=')
	if eq <= 0 || eq == len(name)-1 || strings.IndexByte(name[eq+1:], '=') >= 0 {
		return "", "", "", false
	}
	kind := name[:eq]
	device = name[eq+1:]

	slash := strings.IndexByte(kind, '/')
	if slash <= 0 || slash == len(kind)-1 || strings.IndexByte(kind[slash+1:], '/') >= 0 {
		return "", "", "", false
	}
	vendor = kind[:slash]
	class = kind[slash+1:]

	if !validCDIVendor(vendor) || !validCDIClass(class) || !validCDIDeviceName(device) {
		return "", "", "", false
	}
	return vendor, class, device, true
}

// IsCDIDevice reports whether name is a qualified CNCF CDI device identifier.
func IsCDIDevice(name string) bool {
	_, _, _, ok := ParseCDIDevice(name)
	return ok
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIAlpha(c) || (c >= '0' && c <= '9')
}

func validCDIVendor(s string) bool {
	if len(s) < 3 || !isASCIIAlpha(s[0]) || !isASCIIAlnum(s[len(s)-1]) || !strings.ContainsRune(s, '.') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlnum(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func validCDIClass(s string) bool {
	if len(s) == 0 || !isASCIIAlpha(s[0]) || !isASCIIAlnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validCDIDeviceName(s string) bool {
	if len(s) == 0 || !isASCIIAlnum(s[0]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}
