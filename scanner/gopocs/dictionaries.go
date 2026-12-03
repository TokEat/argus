package gopocs

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/TokEat/argus/scanner/structs"
)

const defaultDictDir = "config/dict"

var (
	dictMu            sync.RWMutex
	embeddedShiroKeys string
	embeddedDicts     map[string]string
)

func init() {
	embeddedShiroKeys = ShiroKeys
	embeddedDicts = map[string]string{
		"ftp.txt":         ftpUserPasswdDict,
		"mssql.txt":       mssqlUserPasswdDict,
		"mysql.txt":       mysqlUserPasswdDict,
		"oracle.txt":      oracleUserPasswdDict,
		"postgresql.txt":  postgreSQLUserPasswdDict,
		"rdp.txt":         rdpUserPasswdDict,
		"redis.txt":       redisUserPasswdDict,
		"smb.txt":         smbUserPasswdDict,
		"ssh.txt":         sshUserPasswdDict,
		"telnet.txt":      telnetUserPasswdDict,
		"dm.txt":          dmUserPassDict,
		"kingbase.txt":    kingbaseUserPasswdDict,
		"vnc.txt":         vncPasswordDict,
		"shirokeys.txt":   ShiroKeys,
		"machineKeys.txt": defaultMachineKeys,
	}
}

// InitDictionaries is retained as a concurrency-safe compatibility hook.
// Dictionary overrides are resolved per-invocation from HostInfo.DictDir (or
// config/dict) with immutable embedded fallbacks, avoiding global string races.
func InitDictionaries() {
	dictMu.Lock()
	dictMu.Unlock()
}

func effectiveDictDir(info *structs.HostInfo) string {
	if info != nil && strings.TrimSpace(info.DictDir) != "" {
		return filepath.Clean(strings.TrimSpace(info.DictDir))
	}
	return defaultDictDir
}

func resolveDict(info *structs.HostInfo, fileName string) string {
	candidate := filepath.Join(effectiveDictDir(info), fileName)
	if stat, err := os.Stat(candidate); err == nil && !stat.IsDir() {
		if data, readErr := os.ReadFile(candidate); readErr == nil {
			return string(data)
		}
	}
	return embeddedDicts[fileName]
}

func resolveShiroKeys(info *structs.HostInfo) string {
	dictMu.RLock()
	override := ShiroKeys
	dictMu.RUnlock()
	if override != embeddedShiroKeys {
		return override
	}
	return resolveDict(info, "shirokeys.txt")
}
