package clientcap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"131.0.6778.85", "131", 1},
		{"131.0.0.0", "131", 0},
		{"130.0.6723.116", "131", -1},
		{"10.0p2", "9.9", 1},
		{"9.9p1", "9.9", 0},
		{"9.8p1", "9.9", -1},
		{"1.24", "1.24.0", 0},
		{"1.25.1", "1.24", 1},
		{"132.0b4", "132", 0},
	}

	for _, tc := range tests {
		got, err := CompareVersions(tc.a, tc.b)
		if err != nil {
			t.Errorf("CompareVersions(%q, %q) error: %v", tc.a, tc.b, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestEmbeddedKBPassesSchema(t *testing.T) {
	kb, err := LoadEmbeddedKB()
	if err != nil {
		t.Fatalf("LoadEmbeddedKB failed: %v", err)
	}
	if len(kb.Apps) < 5 {
		t.Fatalf("expected at least 5 entries in embedded apps.json, got %d", len(kb.Apps))
	}

	// Spot check Chrome lookup on all 3 OSes.
	for _, tc := range []struct {
		os   string
		name string
	}{
		{"windows", "chrome.exe"},
		{"darwin", "Google Chrome"},
		{"linux", "google-chrome"},
	} {
		entry, ok := kb.Match(tc.os, "tls", tc.name)
		if !ok || entry.ID != "google-chrome" {
			t.Errorf("Match(%q, tls, %q) = (%+v, %v), want google-chrome", tc.os, tc.name, entry, ok)
		}
	}
}

func TestKBSchemaRequiresSource(t *testing.T) {
	missingSource := []byte(`{
		"apps": [
			{
				"id": "no-source-app",
				"name": "No Source",
				"protocol": "tls",
				"executables": {"linux": ["nosource"]},
				"min_version": "1.0",
				"algorithm": "X25519MLKEM768",
				"verified": "2026-12-12"
			}
		]
	}`)
	if _, err := ParseKB(missingSource); err == nil {
		t.Fatalf("expected ParseKB to fail when 'source' is missing")
	}

	invalidURL := []byte(`{
		"apps": [
			{
				"id": "bad-source-app",
				"name": "Bad Source",
				"protocol": "tls",
				"executables": {"linux": ["badsource"]},
				"min_version": "1.0",
				"algorithm": "X25519MLKEM768",
				"source": "not-a-url",
				"verified": "2026-12-12"
			}
		]
	}`)
	if _, err := ParseKB(invalidURL); err == nil {
		t.Fatalf("expected ParseKB to fail when 'source' is not an http(s) URL")
	}
}

func TestLoadKBMergeUserPriority(t *testing.T) {
	userFile := filepath.Join(t.TempDir(), "custom-apps.json")
	userJSON := `{
		"apps": [
			{
				"id": "google-chrome",
				"name": "Google Chrome (Custom)",
				"protocol": "tls",
				"executables": {"darwin": ["Google Chrome"], "windows": ["chrome.exe"], "linux": ["chrome"]},
				"min_version": "135",
				"algorithm": "X25519MLKEM768",
				"source": "https://example.com/internal-policy",
				"verified": "2026-12-12"
			}
		]
	}`
	if err := os.WriteFile(userFile, []byte(userJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	kb, err := LoadKB(userFile)
	if err != nil {
		t.Fatalf("LoadKB failed: %v", err)
	}

	entry, ok := kb.Match("windows", "tls", "chrome.exe")
	if !ok {
		t.Fatalf("expected match for chrome.exe")
	}
	if entry.MinVersion != "135" || entry.Source != "https://example.com/internal-policy" {
		t.Errorf("user override did not take priority: %+v", entry)
	}

	// Non-overridden embedded entries remain available.
	if _, ok := kb.Match("darwin", "tls", "Safari"); !ok {
		t.Errorf("expected embedded Safari entry to remain after merge")
	}

	// Invalid user JSON file must return error naming file.
	badFile := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badFile, []byte("{not json"), 0o600)
	if _, err := LoadKB(badFile); err == nil {
		t.Errorf("expected error for invalid JSON user file")
	}
}

func TestREADMEAppsJSONExamplePassesSchema(t *testing.T) {
	readmePath := filepath.Join("..", "..", "README.md")
	raw, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("reading README.md: %v", err)
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	const startMarker = "```json\n"
	const endMarker = "\n```"
	start := indexAfter(content, startMarker)
	if start < 0 {
		t.Fatalf("no ```json example block found in README.md")
	}
	rest := content[start:]
	end := indexBefore(rest, endMarker)
	if end < 0 {
		t.Fatalf("unterminated ```json block in README.md")
	}
	exampleJSON := rest[:end]
	if _, err := ParseKB([]byte(exampleJSON)); err != nil {
		t.Fatalf("README.md apps.json example failed schema validation: %v", err)
	}
}

func indexAfter(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i + len(sub)
		}
	}
	return -1
}

func indexBefore(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestValidateKBAllErrorBranchesAndMergeEdgeCases(t *testing.T) {
	validEntry := func() AppEntry {
		return AppEntry{
			ID:          "demo",
			Name:        "Demo App",
			Protocol:    "tls",
			Executables: map[string][]string{"linux": {"demo"}},
			MinVersion:  "1.0",
			Algorithm:   "X25519MLKEM768",
			Source:      "https://example.com/pqc",
			Verified:    "2026-12-12",
		}
	}

	if err := ValidateKB(nil); err == nil {
		t.Errorf("expected error for nil KB")
	}
	if err := ValidateKB(&KnowledgeBase{}); err == nil {
		t.Errorf("expected error for empty KB")
	}

	badCases := []struct {
		name   string
		mutate func(*AppEntry)
	}{
		{"missing id", func(e *AppEntry) { e.ID = "" }},
		{"missing name", func(e *AppEntry) { e.Name = "" }},
		{"invalid protocol", func(e *AppEntry) { e.Protocol = "ftp" }},
		{"unknown os", func(e *AppEntry) { e.Executables = map[string][]string{"freebsd": {"demo"}} }},
		{"no executables", func(e *AppEntry) { e.Executables = map[string][]string{"linux": {"  "}} }},
		{"invalid min_version", func(e *AppEntry) { e.MinVersion = "abc" }},
		{"missing algorithm", func(e *AppEntry) { e.Algorithm = "" }},
		{"non-http source", func(e *AppEntry) { e.Source = "ftp://example.com/pqc" }},
		{"invalid verified date", func(e *AppEntry) { e.Verified = "12-12-2026" }},
	}

	for _, tc := range badCases {
		e := validEntry()
		tc.mutate(&e)
		if err := ValidateKB(&KnowledgeBase{Apps: []AppEntry{e}}); err == nil {
			t.Errorf("ValidateKB(%s): expected error", tc.name)
		}
	}

	// Duplicate IDs.
	e1, e2 := validEntry(), validEntry()
	if err := ValidateKB(&KnowledgeBase{Apps: []AppEntry{e1, e2}}); err == nil {
		t.Errorf("expected error for duplicate IDs")
	}

	// MergeKB nil edge cases.
	base := &KnowledgeBase{Apps: []AppEntry{e1}}
	if MergeKB(base, nil) != base {
		t.Errorf("MergeKB(base, nil) should return base")
	}
	if MergeKB(nil, base) != base {
		t.Errorf("MergeKB(nil, override) should return override")
	}

	// LoadKB with missing user file returns error; empty path loads embedded KB.
	if _, err := LoadKB(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Errorf("expected error for nonexistent apps-db file")
	}
	if kb, err := LoadKB(""); err != nil || kb == nil {
		t.Errorf("LoadKB('') failed: %v", err)
	}

	// Match nil KB / empty candidates / default GOOS.
	var nilKB *KnowledgeBase
	if _, ok := nilKB.Match("linux", "tls", "demo"); ok {
		t.Errorf("nil KB Match should return false")
	}
	if _, ok := base.Match("", "tls", "   "); ok {
		t.Errorf("empty candidate Match should return false")
	}

	// ParseVersionSegments / CompareVersions error cases.
	if _, err := ParseVersionSegments(""); err == nil {
		t.Errorf("expected error for empty version")
	}
	if _, err := ParseVersionSegments("v-only"); err == nil {
		t.Errorf("expected error for non-numeric version")
	}
	if _, err := CompareVersions("bad", "1.0"); err == nil {
		t.Errorf("expected error comparing invalid version A")
	}
	if _, err := CompareVersions("1.0", "bad"); err == nil {
		t.Errorf("expected error comparing invalid version B")
	}
}
