package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 静态守卫：deploy/db/init/[0-9]*.sql 必须全部自记版本号，且最高版本等于 RequiredSchemaVersion，
// 同时 legacy/versions.txt 不得混入新版本体系文件号。无需数据库，任何环境都会执行。
func TestInitSQLStampsRequiredVersion(t *testing.T) {
	root := "../../.."
	if _, err := os.Stat(root + "/go.mod"); err != nil {
		t.Fatalf("cannot locate repo root: %v", err)
	}
	initFiles, err := filepath.Glob(root + "/deploy/db/init/[0-9]*.sql")
	if err != nil || len(initFiles) == 0 {
		t.Fatalf("deploy/db/init SQL files are missing: %v", err)
	}
	legacyBytes, err := os.ReadFile(root + "/deploy/db/legacy/versions.txt")
	if err != nil {
		t.Fatalf("read legacy/versions.txt failed: %v", err)
	}
	legacySet := make(map[string]bool)
	for _, line := range strings.Split(string(legacyBytes), "\n") {
		if v := strings.TrimSpace(line); v != "" {
			legacySet[v] = true
		}
	}

	versionPrefix := strings.SplitN(RequiredSchemaVersion, "_", 2)[0]
	highestVer := ""
	stamped := false
	for _, sqlPath := range initFiles {
		base := filepath.Base(sqlPath)
		ver := strings.SplitN(base, "_", 2)[0]
		if ver > highestVer {
			highestVer = ver
		}
		if legacySet[ver] {
			t.Fatalf("version %q exists in both deploy/db/init/%s and deploy/db/legacy/versions.txt", ver, base)
		}
		content, err := os.ReadFile(sqlPath)
		if err != nil {
			t.Fatalf("read %s failed: %v", sqlPath, err)
		}
		sql := string(content)
		if !strings.Contains(sql, "VALUES ('"+ver+"', '") ||
			!strings.Contains(sql, ", 'psql-managed', now())") {
			t.Fatalf("%s must self-stamp version %q with psql-managed checksum", base, ver)
		}
		if ver == versionPrefix {
			stamped = true
		}
		for _, banned := range []string{
			"CREATE TABLE public.cron_tasks",
			"CREATE TABLE public.notification_rules",
			"CREATE TABLE public.asset_change_logs",
			"CREATE VIEW public.tenant_quota",
		} {
			if strings.Contains(sql, banned) {
				t.Fatalf("%s still contains dropped legacy object: %q", base, banned)
			}
		}
	}
	if !stamped {
		t.Fatalf("no init SQL file matches required version %q", RequiredSchemaVersion)
	}
	if highestVer != versionPrefix {
		t.Fatalf("RequiredSchemaVersion = %q lags behind latest deploy/db/init SQL version %q", RequiredSchemaVersion, highestVer)
	}
}

// 真实库校验（make db-verify 注入 ARGUS_VERIFY_DSN，指向由 deploy/db/init/*.sql
// 导入完成的库）：版本校验 + 结构契约必须全部通过。
func TestVerifyDatabaseReadyOnInitSQLDatabase(t *testing.T) {
	dsn := os.Getenv("ARGUS_VERIFY_DSN")
	if dsn == "" {
		t.Skip("ARGUS_VERIFY_DSN not set; run via make db-verify")
	}
	conn, err := OpenDB(dsn)
	if err != nil {
		t.Fatalf("open verify dsn: %v", err)
	}
	if err := VerifyDatabaseReady(conn); err != nil {
		t.Fatalf("VerifyDatabaseReady failed on init-SQL database: %v", err)
	}
}
