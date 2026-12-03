package engine

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryArchitectureBoundaries(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	deletedLegacyPaths := []string{
		"scanner/common/icmp.go",
		"scanner/utils/cdn",
		"scanner/embed",
		"scanner/internal/engine/runtime_legacy.go",
	}
	for _, rel := range deletedLegacyPaths {
		if _, statErr := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); !os.IsNotExist(statErr) {
			t.Errorf("superseded legacy path %q must stay deleted (stat err = %v)", rel, statErr)
		}
	}

	assertForbiddenImports(t, filepath.Join(repoRoot, "shared", "proto"), []string{
		"github.com/TokEat/argus/scanner",
		"github.com/TokEat/argus/server",
		"github.com/TokEat/argus/mcp",
	})

	assertForbiddenImports(t, filepath.Join(repoRoot, "scanner"), []string{
		"github.com/TokEat/argus/server",
		"github.com/TokEat/argus/mcp",
		"github.com/TokEat/argus/scanner/utils/cdn",
		"github.com/TokEat/argus/scanner/embed",
	})
}

func assertForbiddenImports(t *testing.T, dir string, forbiddenPrefixes []string) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == "generated" || entry.Name() == "vendor" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			relDir, relErr := filepath.Rel(dir, path)
			if relErr == nil && filepath.ToSlash(relDir) == "lib" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".pb.go") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imp := range parsed.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			for _, forbidden := range forbiddenPrefixes {
				if impPath == forbidden || strings.HasPrefix(impPath, forbidden+"/") {
					t.Errorf("%s imports forbidden package %q (violates unidirectional module boundary %q)", path, impPath, forbidden)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
}
