// SPDX-License-Identifier: Apache-2.0

package archtest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// browserStorage matches any use of storage that the browser keeps. "caches" is also an
// ordinary word, so only its use as an object or taken from the global one counts.
var browserStorage = regexp.MustCompile(`\b(?:localStorage|sessionStorage|indexedDB|cookieStore|CacheStorage)\b` +
	`|\bdocument\s*(?:\?\.\s*|\.\s*|(?:\?\.)?\[\s*["'` + "`" + `])cookie\b` +
	`|\bcaches\s*(?:\?\.\s*|\.\s*|(?:\?\.)?\[\s*["'` + "`" + `])(?:open|match|has|keys|delete)\b` +
	`|\b(?:window|self|globalThis)\s*(?:\?\.\s*|\.\s*|(?:\?\.)?\[\s*["'` + "`" + `])caches\b` +
	`|\{[^{}]*\b(?:caches|cookie)\b[^{}]*\}\s*=\s*(?:window|self|globalThis|document)\b`)

// browserStorageAllowed is the one file that may name browser storage: the Playwright test
// that records every use of it while the real page runs.
const browserStorageAllowed = "scheduler/web/e2e/browser-storage.spec.ts"

var frontendExts = []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".html", ".vue", ".svelte", ".qml"}

// Directories that hold no source of ours: installed packages, build output, test output.
var notSourceDirs = []string{"node_modules", "dist", "build", "vendor", "testdata", "test-results", "screenshots"}

// TestNoBrowserStorage: the web UI keeps nothing in the browser. What must last belongs in
// the daemon's database; the rest lives in memory or in the address.
func TestNoBrowserStorage(t *testing.T) {
	scanned := map[string]bool{}
	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != repoRoot && (strings.HasPrefix(d.Name(), ".") || slices.Contains(notSourceDirs, d.Name())) {
				return filepath.SkipDir
			}
			return nil
		}
		if !slices.Contains(frontendExts, filepath.Ext(p)) {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		scanned[rel] = true
		if rel == browserStorageAllowed {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range browserStorage.FindAllIndex(src, -1) {
			line := 1 + strings.Count(string(src[:m[0]]), "\n")
			t.Errorf("%s:%d: browser storage is not allowed (%q): keep state in the daemon's database, in memory or in the address", rel, line, src[m[0]:m[1]])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A moved source tree must not leave the test passing over nothing.
	for _, f := range []string{"scheduler/web/index.html", "scheduler/web/src/App.tsx", "scheduler/web/src/store.ts", browserStorageAllowed} {
		if !scanned[f] {
			t.Errorf("%s was not scanned: update this test to where the web UI's source is", f)
		}
	}
}

func TestBrowserStoragePattern(t *testing.T) {
	for _, s := range []string{
		`localStorage.getItem("x")`, `window.sessionStorage`, `window["localStorage"]`, `indexedDB.open("x")`,
		`document.cookie = "a=b"`, `document["cookie"]`, `document?.cookie`, `await cookieStore.get("a")`,
		`caches.open("v1")`, `caches?.match(r)`, `caches["open"]("v1")`, `window.caches`, `globalThis["caches"]`,
		`const { caches } = window`, `const { cookie } = document`,
	} {
		if !browserStorage.MatchString(s) {
			t.Errorf("not caught: %s", s)
		}
	}
	for _, s := range []string{
		`// the build caches. Open jobs keep theirs`, `config.caches.registry_url`, `const { caches } = config`,
		`headers.cookie`, `"storage-usage"`, `localStorageless`,
	} {
		if browserStorage.MatchString(s) {
			t.Errorf("wrongly caught: %s", s)
		}
	}
}
