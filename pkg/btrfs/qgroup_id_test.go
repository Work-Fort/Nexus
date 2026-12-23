// SPDX-License-Identifier: Apache-2.0
package btrfs

import (
	"errors"
	"testing"
)

func TestQgroupIDRoundTrip(t *testing.T) {
	for _, s := range []string{"0/5", "1/256", "1/281474976710655", "2/7"} {
		q, err := ParseQgroupID(s)
		if err != nil {
			t.Fatalf("ParseQgroupID(%q): %v", s, err)
		}
		if got := FormatQgroupID(q); got != s {
			t.Errorf("FormatQgroupID(ParseQgroupID(%q)) = %q", s, got)
		}
	}
	if q := QgroupID(1, 300); q != 1<<48|300 {
		t.Errorf("QgroupID(1, 300) = %#x", q)
	}
	if got := qgroupSysfsName(QgroupID(1, 300)); got != "1_300" {
		t.Errorf("qgroupSysfsName = %q, want 1_300", got)
	}
}

func TestParseQgroupIDRejects(t *testing.T) {
	for _, s := range []string{"", "1", "1/", "/2", "x/2", "1/x", "65536/1", "1/281474976710656", "-1/2"} {
		if _, err := ParseQgroupID(s); !errors.Is(err, ErrInvalidQgroupID) {
			t.Errorf("ParseQgroupID(%q) err = %v, want ErrInvalidQgroupID", s, err)
		}
	}
	for _, s := range []string{"0/256", "1/0"} {
		if _, err := ParseGroupQgroupID(s); !errors.Is(err, ErrInvalidQgroupID) {
			t.Errorf("ParseGroupQgroupID(%q) err = %v, want ErrInvalidQgroupID", s, err)
		}
	}
	if q, err := ParseGroupQgroupID("1/9"); err != nil || q != QgroupID(1, 9) {
		t.Errorf("ParseGroupQgroupID(1/9) = %#x, %v", q, err)
	}
}

func TestReadQgroupDirMissing(t *testing.T) {
	if _, err := readQgroupDir(t.TempDir() + "/1_9"); !errors.Is(err, ErrQuotaNotEnabled) {
		t.Errorf("err = %v, want ErrQuotaNotEnabled", err)
	}
}
