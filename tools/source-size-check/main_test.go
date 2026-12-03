package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRejectsNewOversizedFile(t *testing.T) {
	root := t.TempDir()
	writeLines(t, filepath.Join(root, "server", "large.go"), 801)

	result, err := scan(root, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(result.Violations) != 1 || result.Violations[0].Path != "server/large.go" {
		t.Fatalf("violations = %+v, want server/large.go", result.Violations)
	}
}

func TestScanAllowsFileWithinRecordedBaseline(t *testing.T) {
	root := t.TempDir()
	writeLines(t, filepath.Join(root, "server", "legacy.go"), 900)

	result, err := scan(root, map[string]int{"server/legacy.go": 900})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(result.Violations) != 0 {
		t.Fatalf("violations = %+v, want none", result.Violations)
	}
	if len(result.BaselineWarnings) != 1 {
		t.Fatalf("baseline warnings = %+v, want one", result.BaselineWarnings)
	}
}

func TestScanRejectsBaselineWhenZeroDebtEnforced(t *testing.T) {
	root := t.TempDir()
	writeLines(t, filepath.Join(root, "server", "legacy.go"), 900)

	result, err := scanWithOptions(root, map[string]int{"server/legacy.go": 900}, scanOptions{
		MaxBaselineEntries: 0,
	})
	if err != nil {
		t.Fatalf("scanWithOptions: %v", err)
	}
	if len(result.Violations) != 1 || result.Violations[0].Path != ".source-size-baseline" {
		t.Fatalf("violations = %+v, want .source-size-baseline max-entries violation", result.Violations)
	}
}

func TestScanRejectsMinifiedSingleLineTSX(t *testing.T) {
	root := t.TempDir()
	minifiedPath := filepath.Join(root, "server-ui", "src", "Minified.tsx")
	if err := os.MkdirAll(filepath.Dir(minifiedPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(minifiedPath, []byte(strings.Repeat("a", 601)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := scan(root, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(result.Violations) != 1 || !strings.Contains(result.Violations[0].Reason, "max single-line length") {
		t.Fatalf("violations = %+v, want max single-line length violation", result.Violations)
	}
}

func TestScanRejectsBaselineGrowth(t *testing.T) {
	root := t.TempDir()
	writeLines(t, filepath.Join(root, "server-ui", "src", "Legacy.tsx"), 711)

	result, err := scan(root, map[string]int{"server-ui/src/Legacy.tsx": 710})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(result.Violations) != 1 || !strings.Contains(result.Violations[0].Reason, "baseline 710") {
		t.Fatalf("violations = %+v, want baseline growth", result.Violations)
	}
}

func TestScanIgnoresGeneratedDirectory(t *testing.T) {
	root := t.TempDir()
	writeLines(t, filepath.Join(root, "shared", "generated", "large.go"), 1200)

	result, err := scan(root, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(result.Violations) != 0 {
		t.Fatalf("violations = %+v, want generated directory ignored", result.Violations)
	}
}

func TestScanEnforcesBidirectionalRatchet(t *testing.T) {
	root := t.TempDir()
	writeLines(t, filepath.Join(root, "server", "shrunk_below_limit.go"), 750)
	writeLines(t, filepath.Join(root, "server", "shrunk_with_slack.go"), 850)

	result, err := scan(root, map[string]int{
		"server/shrunk_below_limit.go": 900,
		"server/shrunk_with_slack.go":  920,
		"server/deleted.go":            950,
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(result.Violations) != 3 {
		t.Fatalf("violations = %+v, want 3 bidirectional ratchet failures", result.Violations)
	}
	if !strings.Contains(result.Violations[0].Reason, "missing file") {
		t.Fatalf("expected missing file violation, got %+v", result.Violations[0])
	}
	if !strings.Contains(result.Violations[1].Reason, "within threshold") {
		t.Fatalf("expected within-threshold violation, got %+v", result.Violations[1])
	}
	if !strings.Contains(result.Violations[2].Reason, "tighten ceiling to 850") {
		t.Fatalf("expected slack ceiling violation, got %+v", result.Violations[2])
	}
}

func writeLines(t *testing.T, path string, count int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x\n", count)), 0o644); err != nil {
		t.Fatal(err)
	}
}
