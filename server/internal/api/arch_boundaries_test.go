package api

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerModuleArchitectureBoundaries(t *testing.T) {
	serverRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve server root: %v", err)
	}
	fset := token.NewFileSet()
	err = filepath.WalkDir(serverRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".pb.go") {
			return nil
		}
		rel, relErr := filepath.Rel(serverRoot, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)

		parsed, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imp := range parsed.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if impPath == "github.com/TokEat/argus/scanner" || strings.HasPrefix(impPath, "github.com/TokEat/argus/scanner/") {
				t.Errorf("server/%s imports scanner package %q; server must communicate with scanner only via shared/proto contracts", rel, impPath)
			}
			if strings.HasPrefix(rel, "internal/api/") && !strings.HasSuffix(rel, "_test.go") {
				if strings.HasPrefix(impPath, "github.com/TokEat/argus/server/internal/cloud/") {
					isBlankRegistration := rel == "internal/api/router_dependencies.go" && imp.Name != nil && imp.Name.Name == "_"
					if !isBlankRegistration {
						t.Errorf("server/%s directly imports concrete cloud provider %q; depend on server/internal/cloud interfaces/catalog instead", rel, impPath)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk server root: %v", err)
	}
}
