package common

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TokEat/argus/scanner/structs"
)

func TestCLITypedRuleLoadersPreserveRiskLevelAndRejectInvalidYAML(t *testing.T) {
	prevCfg := structs.GlobalConfig
	prevWorkflow := structs.WorkFlowDB
	prevDir := structs.DirDB
	prevFinger := structs.FingerprintDB
	t.Cleanup(func() {
		structs.GlobalConfig = prevCfg
		structs.WorkFlowDB = prevWorkflow
		structs.DirDB = prevDir
		structs.FingerprintDB = prevFinger
	})

	dir := t.TempDir()
	wfPath := filepath.Join(dir, "workflow.yaml")
	dirPath := filepath.Join(dir, "dir.yaml")
	fingerPath := filepath.Join(dir, "finger.yaml")

	if err := os.WriteFile(wfPath, []byte("Apache-Shiro:\n  type:\n    - root\n    - dir-fallback\n  risk_level: HIGH\n  pocs:\n    - shiro-key.yaml\n"), 0o600); err != nil {
		t.Fatalf("write workflow.yaml: %v", err)
	}
	if err := os.WriteFile(dirPath, []byte("Apache-Shiro:\n  - /login\n"), 0o600); err != nil {
		t.Fatalf("write dir.yaml: %v", err)
	}
	if err := os.WriteFile(fingerPath, []byte("Apache-Shiro:\n  - 'header=\"rememberMe=deleteMe\"'\n"), 0o600); err != nil {
		t.Fatalf("write finger.yaml: %v", err)
	}

	structs.GlobalConfig = structs.Config{
		RuleFilesOnly:        true,
		WorkflowYamlPath:     wfPath,
		DirSearchYaml:        dirPath,
		FingerConfigFilePath: fingerPath,
	}

	if err := loadCLIWorkFlowDB(); err != nil {
		t.Fatalf("loadCLIWorkFlowDB: %v", err)
	}
	gotWF := structs.WorkFlowDB["Apache-Shiro"]
	if !gotWF.RootType || !gotWF.DirFallback || gotWF.RiskLevel != "high" {
		t.Fatalf("unexpected workflow entity: %#v", gotWF)
	}

	if err := loadCLIDirDB(); err != nil {
		t.Fatalf("loadCLIDirDB: %v", err)
	}
	if len(structs.DirDB["/login"]) != 1 || structs.DirDB["/login"][0] != "Apache-Shiro" {
		t.Fatalf("unexpected dir db: %#v", structs.DirDB)
	}

	if err := parseFingerDB(); err != nil {
		t.Fatalf("parseFingerDB: %v", err)
	}
	if len(structs.FingerprintDB) != 1 || structs.FingerprintDB[0].ProductName != "Apache-Shiro" {
		t.Fatalf("unexpected finger db: %#v", structs.FingerprintDB)
	}

	// Malformed non-list YAML must return an error instead of panicking.
	if err := os.WriteFile(dirPath, []byte("Apache-Shiro: 123\n"), 0o600); err != nil {
		t.Fatalf("overwrite dir.yaml: %v", err)
	}
	if err := loadCLIDirDB(); err == nil {
		t.Fatal("expected malformed dir.yaml to return an error")
	}
}
