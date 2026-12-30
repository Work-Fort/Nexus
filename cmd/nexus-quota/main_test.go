// SPDX-License-Identifier: Apache-2.0
package main

import "testing"

func TestParseSubvolArgs(t *testing.T) {
	dir, id, size, err := parseSubvolArgs([]string{"/data", "256", "4096"})
	if err != nil || dir != "/data" || id != 256 || size != 4096 {
		t.Errorf("got %q %d %d %v", dir, id, size, err)
	}
	for name, args := range map[string][]string{
		"too few":          {"/data", "256"},
		"too many":         {"/data", "256", "1", "x"},
		"top level tree":   {"/data", "5", "1"},
		"reserved id":      {"/data", "255", "1"},
		"qgroup level":     {"/data", "281474976710912", "1"}, // 1/256
		"id not a number":  {"/data", "x", "1"},
		"negative id":      {"/data", "-1", "1"},
		"zero bytes":       {"/data", "256", "0"},
		"bytes not number": {"/data", "256", "1G"},
	} {
		if _, _, _, err := parseSubvolArgs(args); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestParseGroupArgs(t *testing.T) {
	dir, group, size, err := parseGroupArgs([]string{"/data", "1/300", "4096"})
	if err != nil || dir != "/data" || group != 1<<48|300 || size != 4096 {
		t.Errorf("got %q %#x %d %v", dir, group, size, err)
	}
	for name, args := range map[string][]string{
		"too few":      {"/data", "1/300"},
		"level 0":      {"/data", "0/300", "1"},
		"id 0":         {"/data", "1/0", "1"},
		"not a qgroup": {"/data", "300", "1"},
		"zero bytes":   {"/data", "1/300", "0"},
		"bad bytes":    {"/data", "1/300", "1G"},
	} {
		if _, _, _, err := parseGroupArgs(args); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestParseAssignArgs(t *testing.T) {
	path, group, err := parseAssignArgs([]string{"/data/d", "1/7"})
	if err != nil || path != "/data/d" || group != 1<<48|7 {
		t.Errorf("got %q %#x %v", path, group, err)
	}
	for name, args := range map[string][]string{
		"too few":  {"/data/d"},
		"too many": {"/data/d", "1/7", "x"},
		"level 0":  {"/data/d", "0/7"},
	} {
		if _, _, err := parseAssignArgs(args); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestParseSnapshotArgs(t *testing.T) {
	a, err := parseSnapshotArgs([]string{"/d/src", "/d/snaps", "s1", "1/300", "ro"})
	if err != nil || a.src != "/d/src" || a.destDir != "/d/snaps" || a.name != "s1" || a.group != 1<<48|300 || !a.readOnly {
		t.Fatalf("got %+v %v", a, err)
	}
	if a, err := parseSnapshotArgs([]string{"/d/src", "/d", "s1", "1/300", "rw"}); err != nil || a.readOnly {
		t.Fatalf("rw: %+v %v", a, err)
	}
	for name, args := range map[string][]string{
		"too few":     {"/d/src", "/d", "s1", "1/300"},
		"slash name":  {"/d/src", "/d", "a/b", "1/300", "ro"},
		"dot name":    {"/d/src", "/d", ".", "1/300", "ro"},
		"dotdot name": {"/d/src", "/d", "..", "1/300", "ro"},
		"nul name":    {"/d/src", "/d", "a\x00", "1/300", "ro"},
		"empty name":  {"/d/src", "/d", "", "1/300", "ro"},
		"level 0":     {"/d/src", "/d", "s", "0/300", "ro"},
		"level 2":     {"/d/src", "/d", "s", "2/300", "ro"},
		"zero id":     {"/d/src", "/d", "s", "1/0", "ro"},
		"bad mode":    {"/d/src", "/d", "s", "1/300", "readonly"},
	} {
		if _, err := parseSnapshotArgs(args); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
