package gopocs

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/TokEat/argus/scanner/structs"
)

func TestResolveDictHonorsScopedDictDirWithoutMutatingBaseline(t *testing.T) {
	customDir := t.TempDir()
	files := map[string]string{
		"mysql.txt":       "custom_mysql : secret_mysql\n",
		"dm.txt":          "custom_dm : secret_dm\n",
		"kingbase.txt":    "custom_kb : secret_kb\n",
		"vnc.txt":         "secret_vnc\n",
		"shirokeys.txt":   "custom_shiro_key==\n",
		"machineKeys.txt": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,0123456789abcdef0123456789abcdef\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(customDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	scoped := &structs.HostInfo{DictDir: customDir}
	for _, name := range []string{"mysql.txt", "dm.txt", "kingbase.txt", "vnc.txt"} {
		if got := resolveDict(scoped, name); got != files[name] {
			t.Fatalf("resolveDict(%s) = %q, want %q", name, got, files[name])
		}
	}
	if got := resolveShiroKeys(scoped); got != files["shirokeys.txt"] {
		t.Fatalf("resolveShiroKeys = %q, want %q", got, files["shirokeys.txt"])
	}
	keys := loadMachineKeysFor(scoped)
	if len(keys) != 1 || keys[0].validationKey != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected scoped machine keys: %#v", keys)
	}

	// Default invocation must still see the immutable embedded baselines.
	defaultInfo := &structs.HostInfo{DictDir: filepath.Join(customDir, "missing")}
	if got := resolveDict(defaultInfo, "mysql.txt"); got == files["mysql.txt"] || got == "" {
		t.Fatalf("expected embedded mysql fallback, got %q", got)
	}
}

func TestDictionaryResolutionIsRaceFreeAcrossConcurrentWorkers(t *testing.T) {
	customDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(customDir, "ssh.txt"), []byte("ops : p@ss\n"), 0o600); err != nil {
		t.Fatalf("write ssh.txt: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			InitDictionaries()
			var info *structs.HostInfo
			if idx%2 == 0 {
				info = &structs.HostInfo{DictDir: customDir}
			} else {
				info = &structs.HostInfo{}
			}
			_ = resolveDict(info, "ssh.txt")
			_ = resolveDict(info, "dm.txt")
			_ = resolveDict(info, "kingbase.txt")
			_ = resolveDict(info, "vnc.txt")
			_ = resolveShiroKeys(info)
			_ = loadMachineKeysFor(info)
		}(i)
	}
	wg.Wait()
}
