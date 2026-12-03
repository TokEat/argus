package agent

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/TokEat/argus/scanner/internal/arsenal"
	"github.com/TokEat/argus/scanner/internal/engine"
)

func (w *Worker) syncRules() {
	w.rulesMu.Lock()
	defer w.rulesMu.Unlock()

	w.activatePendingRulesLocked()
	log.Println("[Sync] Checking Arsenal DB for updates...")

	// 1. 探测 Server 端 DB hash（轻量级 JSON 请求）
	hashURL := w.apiURL + "/api/v1/arsenals/db/hash"
	resp, err := w.apiGet(hashURL)
	if err != nil {
		log.Printf("[Sync] Failed to fetch DB hash (server may not support DB sync): %v", err)
		return
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var hashResp struct {
		Hash         string `json:"hash"`
		RuleVersion  string `json:"rule_version"`
		ArsenalCount int    `json:"arsenal_count"`
	}
	if err := json.Unmarshal(body, &hashResp); err != nil {
		log.Printf("[Sync] Failed to parse DB hash response: %v", err)
		return
	}

	if hashResp.Hash == "" {
		log.Println("[Sync] Server returned empty hash (no approved rules), skipping")
		w.ruleVersion = hashResp.RuleVersion
		return
	}

	// 2. 与本地存储的 hash 对比
	localHash := w.loadLocalDBHash()
	if localHash == hashResp.Hash {
		if !arsenal.IsRulePackageMaterialized("config", hashResp.Hash) {
			log.Printf("[Sync] Arsenal DB hash is current but config materialization is missing (hash=%s)", truncHash(hashResp.Hash))
			if err := w.prepareOrActivateRulesLocked(hashResp.Hash, hashResp.RuleVersion); err != nil {
				log.Printf("[Sync] Failed to materialize local arsenal.db: %v", err)
			}
			return
		}
		manifest, err := arsenal.ReadRulePackageManifest("config")
		if err != nil || w.bindActivePackageSHA256Locked(manifest) != nil {
			log.Printf("[Sync] Materialized Arsenal package failed SHA-256 verification; refusing to use it")
			return
		}
		log.Printf("[Sync] Arsenal DB up to date (hash=%s, version=%s, rules=%d)",
			truncHash(hashResp.Hash), hashResp.RuleVersion, hashResp.ArsenalCount)
		w.ruleVersion = hashResp.RuleVersion
		return
	}

	// 3. Hash 不同，下载完整 DB 文件
	log.Printf("[Sync] Arsenal DB outdated (local=%s, remote=%s), downloading...",
		truncHash(localHash), truncHash(hashResp.Hash))

	dbURL := w.apiURL + "/api/v1/arsenals/db"
	dbResp, err := w.apiGet(dbURL)
	if err != nil {
		log.Printf("[Sync] Failed to download arsenal.db: %v", err)
		return
	}
	dbData, err := io.ReadAll(dbResp.Body)
	dbResp.Body.Close()
	if err != nil {
		log.Printf("[Sync] Failed to read arsenal.db response: %v", err)
		return
	}

	if len(dbData) == 0 {
		log.Println("[Sync] Downloaded empty DB, skipping")
		return
	}
	declaredPackageSHA256 := strings.TrimSpace(dbResp.Header.Get("X-Arsenal-SHA256"))
	actualPackageSHA256 := fmt.Sprintf("%x", sha256.Sum256(dbData))
	if len(declaredPackageSHA256) != sha256.Size*2 || declaredPackageSHA256 != strings.ToLower(declaredPackageSHA256) || declaredPackageSHA256 != actualPackageSHA256 {
		log.Printf("[Sync] Downloaded Arsenal DB failed package SHA-256 verification")
		return
	}

	// 4. 原子替换：先写临时文件，再 rename
	dbDir := "data"
	_ = os.MkdirAll(dbDir, 0755)
	dbPath := filepath.Join(dbDir, "arsenal.db")

	tmpFile, err := os.CreateTemp(dbDir, "arsenal-*.db.tmp")
	if err != nil {
		log.Printf("[Sync] Failed to create temp file: %v", err)
		return
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.Write(dbData); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		log.Printf("[Sync] Failed to write temp DB file: %v", err)
		return
	}
	tmpFile.Close()

	// 备份旧 DB
	if _, err := os.Stat(dbPath); err == nil {
		backupDir := filepath.Join(dbDir, ".backup")
		_ = os.MkdirAll(backupDir, 0755)
		backupPath := filepath.Join(backupDir, "arsenal.db.bak")
		if oldData, err := os.ReadFile(dbPath); err == nil {
			_ = os.WriteFile(backupPath, oldData, 0644)
		}
	}

	// 原子 rename
	if err := os.Rename(tmpPath, dbPath); err != nil {
		os.Remove(tmpPath)
		log.Printf("[Sync] Failed to replace arsenal.db: %v", err)
		return
	}

	// 5. 先物化为 CLI 形态 config/，成功激活后才保存 hash + 更新版本。
	fileHash := dbResp.Header.Get("X-Arsenal-Hash")
	if fileHash == "" {
		fileHash = actualPackageSHA256
	}
	if err := w.prepareOrActivateRulesLocked(hashResp.Hash, hashResp.RuleVersion); err != nil {
		log.Printf("[Sync] Failed to materialize downloaded arsenal.db: %v", err)
		return
	}

	log.Printf("[Sync] ✅ Arsenal DB cached: size=%d bytes, db_hash=%s, rule_hash=%s, version=%s",
		len(dbData), truncHash(fileHash), truncHash(hashResp.Hash), hashResp.RuleVersion)
}

func (w *Worker) prepareOrActivateRulesLocked(hash, ruleVersion string) error {
	prepared, err := arsenal.PrepareRulePackage(arsenal.MaterializeOptions{
		DBPath:      filepath.Join("data", "arsenal.db"),
		ConfigDir:   "config",
		BackupRoot:  filepath.Join("data", "arsenal", "backups"),
		Hash:        hash,
		RuleVersion: ruleVersion,
		BackupLimit: 3,
	})
	if err != nil {
		return err
	}
	if w.runningTaskCount() > 0 {
		w.replacePendingRulesLocked(prepared)
		log.Printf("[Sync] Prepared rule package hash=%s version=%s; activation deferred until running tasks finish",
			truncHash(hash), ruleVersion)
		return nil
	}
	if err := w.activatePreparedRulesLocked(prepared); err != nil {
		return err
	}
	return nil
}

func (w *Worker) replacePendingRulesLocked(prepared *arsenal.PreparedRulePackage) {
	if w.pendingRules != nil && w.pendingRules.StagingConfigDir != "" {
		_ = os.RemoveAll(filepath.Dir(w.pendingRules.StagingConfigDir))
	}
	w.pendingRules = prepared
}

func (w *Worker) activatePendingRulesIfIdle() {
	w.rulesMu.Lock()
	defer w.rulesMu.Unlock()
	w.activatePendingRulesLocked()
}

func (w *Worker) activatePendingRulesLocked() {
	if w.pendingRules == nil || w.runningTaskCount() > 0 {
		return
	}
	if err := w.activatePreparedRulesLocked(w.pendingRules); err != nil {
		log.Printf("[Sync] Failed to activate pending rule package: %v", err)
		return
	}
	w.pendingRules = nil
}

func (w *Worker) activatePreparedRulesLocked(prepared *arsenal.PreparedRulePackage) error {
	if err := arsenal.ActivatePreparedRulePackage(prepared); err != nil {
		return err
	}
	w.saveLocalDBHash(prepared.Manifest.Hash)
	w.ruleVersion = prepared.Manifest.RuleVersion
	w.activePackageSHA256 = prepared.Manifest.PackageSHA256
	log.Printf("[Sync] ✅ Arsenal rules materialized to config/: hash=%s version=%s pocs=%d",
		truncHash(prepared.Manifest.Hash), prepared.Manifest.RuleVersion, prepared.Manifest.Counts.Pocs)
	return nil
}

// loadLocalDBHash 读取本地存储的 DB hash（用于增量对比）。
func (w *Worker) loadLocalDBHash() string {
	data, err := os.ReadFile("data/.arsenal_hash")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// saveLocalDBHash 保存 DB hash 到本地文件。
func (w *Worker) saveLocalDBHash(hash string) {
	_ = os.MkdirAll("data", 0755)
	_ = os.WriteFile("data/.arsenal_hash", []byte(hash), 0644)
}

// truncHash 截断 hash 用于日志显示。
func truncHash(h string) string {
	if len(h) >= 8 {
		return h[:8]
	}
	if h == "" {
		return "(none)"
	}
	return h
}

func applyAgentRuleFileConfig(cfg *engine.Config) {
	cfg.RuleFilesOnly = true
	cfg.FingerConfigFilePath = filepath.Join("config", "finger.yaml")
	cfg.WorkflowYamlPath = filepath.Join("config", "workflow.yaml")
	cfg.DirSearchYaml = filepath.Join("config", "dir.yaml")
	cfg.ActiveFingerprintTemplate = filepath.Join("config", "active-fingerprints")
	cfg.NucleiTemplate = filepath.Join("config", "pocs")
}
