package main

import (
	"crypto/md5"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func collectManagedFiles(root string, managedFiles []string) (map[string]string, error) {
	files := map[string]string{}
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return files, nil
	} else if err != nil {
		return nil, err
	}
	for _, managed := range managedFiles {
		switch managed {
		case "finger.yaml", "workflow.yaml", "dir.yaml", "subdomains.txt":
			if err := collectFileHash(root, managed, files); err != nil {
				return nil, err
			}
		case "pocs/", "dict/", "active-fingerprints/":
			if err := collectDirHashes(root, strings.TrimSuffix(managed, "/"), files); err != nil {
				return nil, err
			}
		}
	}
	return files, nil
}

func collectFileHash(root, rel string, files map[string]string) error {
	fullPath := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Lstat(fullPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to read symlink %s", fullPath)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", fullPath)
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return err
	}
	files[rel] = fmt.Sprintf("%x", md5.Sum(data))
	return nil
}

func collectDirHashes(root, relDir string, files map[string]string) error {
	fullDir := filepath.Join(root, filepath.FromSlash(relDir))
	info, err := os.Lstat(fullDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to read symlink %s", fullDir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", fullDir)
	}
	return filepath.WalkDir(fullDir, func(filePath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if filePath == fullDir {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to read symlink %s", filePath)
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, filePath)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(filePath)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = fmt.Sprintf("%x", md5.Sum(data))
		return nil
	})
}

func backupConfigDir(configDir, backupRoot string) (string, error) {
	info, err := os.Stat(configDir)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("stat config dir: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s exists but is not a directory", configDir)
	}
	backupDir := filepath.Join(backupRoot, time.Now().UTC().Format("20060102T150405.000000000"))
	if err := copyDir(configDir, filepath.Join(backupDir, "config")); err != nil {
		return "", fmt.Errorf("backup config dir: %w", err)
	}
	return backupDir, nil
}

func validateBackupRoot(configDir, backupRoot string) error {
	configAbs, err := filepath.Abs(configDir)
	if err != nil {
		return fmt.Errorf("resolve config dir: %w", err)
	}
	backupAbs, err := filepath.Abs(backupRoot)
	if err != nil {
		return fmt.Errorf("resolve backup root: %w", err)
	}
	configAbs = filepath.Clean(configAbs)
	backupAbs = filepath.Clean(backupAbs)
	if isSameOrSubpath(backupAbs, configAbs) {
		return fmt.Errorf("backup root must not be inside config dir: %s", backupRoot)
	}
	if realConfig, err := resolveExistingPath(configAbs); err == nil {
		if realBackup, err := resolveExistingPathForWrite(backupAbs); err == nil && isSameOrSubpath(realBackup, realConfig) {
			return fmt.Errorf("backup root must not resolve inside config dir: %s", backupRoot)
		}
	}
	return nil
}

func resolveExistingPath(pathValue string) (string, error) {
	real, err := filepath.EvalSymlinks(pathValue)
	if err != nil {
		return "", err
	}
	return filepath.Clean(real), nil
}

func resolveExistingPathForWrite(pathValue string) (string, error) {
	clean := filepath.Clean(pathValue)
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(real), nil
	}
	parts := []string{}
	current := clean
	for {
		if current == "." || current == string(filepath.Separator) || current == filepath.Dir(current) {
			break
		}
		if _, err := os.Lstat(current); err == nil {
			real, err := filepath.EvalSymlinks(current)
			if err != nil {
				return "", err
			}
			for i := len(parts) - 1; i >= 0; i-- {
				real = filepath.Join(real, parts[i])
			}
			return filepath.Clean(real), nil
		}
		parts = append(parts, filepath.Base(current))
		current = filepath.Dir(current)
	}
	return clean, nil
}

func isSameOrSubpath(candidate, root string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func activateConfigDir(stagingDir, configDir string, managedFiles []string) error {
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	for _, name := range []string{"finger.yaml", "workflow.yaml", "dir.yaml"} {
		if err := replaceFile(filepath.Join(stagingDir, name), filepath.Join(configDir, name)); err != nil {
			return err
		}
	}
	if err := replaceDir(filepath.Join(stagingDir, "pocs"), filepath.Join(configDir, "pocs")); err != nil {
		return err
	}
	if containsManaged(managedFiles, "active-fingerprints/") {
		if err := replaceDir(filepath.Join(stagingDir, "active-fingerprints"), filepath.Join(configDir, "active-fingerprints")); err != nil {
			return err
		}
	}
	if containsManaged(managedFiles, "dict/") {
		if err := replaceDir(filepath.Join(stagingDir, "dict"), filepath.Join(configDir, "dict")); err != nil {
			return err
		}
	}
	if containsManaged(managedFiles, "subdomains.txt") {
		if err := replaceFile(filepath.Join(stagingDir, "subdomains.txt"), filepath.Join(configDir, "subdomains.txt")); err != nil {
			return err
		}
	}
	return nil
}

func containsManaged(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func replaceFile(src, dst string) error {
	if err := rejectSymlink(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %s: %w", dst, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", dst, err)
	}
	tmpPath := tmp.Name()
	if err := copyFileToWriter(src, tmp); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file for %s: %w", dst, err)
	}
	_ = os.Remove(dst)
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	return nil
}

func replaceDir(src, dst string) error {
	if err := rejectSymlink(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %s: %w", dst, err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".new-*")
	if err != nil {
		return fmt.Errorf("create temp dir for %s: %w", dst, err)
	}
	_ = os.RemoveAll(tmp)
	if err := copyDir(src, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("copy replacement dir %s: %w", dst, err)
	}
	old := ""
	if _, err := os.Stat(dst); err == nil {
		old = filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".old-"+time.Now().UTC().Format("20060102T150405.000000000"))
		if err := os.Rename(dst, old); err != nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("move old dir %s: %w", dst, err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("stat old dir %s: %w", dst, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		if old != "" {
			_ = os.Rename(old, dst)
		}
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("replace dir %s: %w", dst, err)
	}
	if old != "" {
		_ = os.RemoveAll(old)
	}
	return nil
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to replace symlink %s", path)
	}
	return nil
}

func copyDir(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to copy symlink %s", src)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", src)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to copy symlink %s", srcPath)
		}
		if entry.IsDir() {
			if err := copyDir(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if err := copyFile(srcPath, dstPath); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := copyFileToWriter(src, out); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func copyFileToWriter(src string, dst io.Writer) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	if _, err := io.Copy(dst, in); err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	return nil
}

func writeValidatedFile(path string, data []byte) error {
	if strings.HasSuffix(strings.ToLower(filepath.Base(path)), ".yaml") || strings.HasSuffix(strings.ToLower(filepath.Base(path)), ".yml") {
		var parsed any
		if err := yaml.Unmarshal(data, &parsed); err != nil {
			return fmt.Errorf("parse yaml %s: %w", path, err)
		}
	}
	return writeFile(path, data)
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %s: %w", path, err)
	}
	return os.WriteFile(path, data, 0o644)
}

func safePocFileName(fileName string) (string, error) {
	raw := strings.TrimSpace(fileName)
	normalized := strings.ReplaceAll(raw, "\\", "/")
	if normalized == "" || path.IsAbs(normalized) {
		return "", fmt.Errorf("unsafe poc filename %q", fileName)
	}
	clean := path.Clean(normalized)
	if clean != normalized || clean == "." || clean == ".." || strings.Contains(clean, "/") {
		return "", fmt.Errorf("unsafe poc filename %q", fileName)
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".yaml") && !strings.HasSuffix(strings.ToLower(clean), ".yml") {
		return "", fmt.Errorf("poc filename must be yaml %q", fileName)
	}
	return clean, nil
}

func safePocAssetPath(fileName string) (string, error) {
	raw := strings.TrimSpace(fileName)
	normalized := strings.ReplaceAll(raw, "\\", "/")
	if normalized == "" || path.IsAbs(normalized) {
		return "", fmt.Errorf("unsafe poc asset path %q", fileName)
	}
	clean := path.Clean(normalized)
	if clean != normalized || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("unsafe poc asset path %q", fileName)
	}
	if strings.HasSuffix(strings.ToLower(clean), ".yaml") || strings.HasSuffix(strings.ToLower(clean), ".yml") {
		return "", fmt.Errorf("poc asset path must not be a yaml template %q", fileName)
	}
	return clean, nil
}

func safeConfigAssetPath(fileName string) (relPath string, root string, err error) {
	raw := strings.TrimSpace(fileName)
	normalized := strings.ReplaceAll(raw, "\\", "/")
	if normalized == "" || path.IsAbs(normalized) {
		return "", "", fmt.Errorf("unsafe config asset path %q", fileName)
	}
	clean := path.Clean(normalized)
	if clean != normalized || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", "", fmt.Errorf("unsafe config asset path %q", fileName)
	}
	if clean == "subdomains.txt" {
		return clean, "subdomains.txt", nil
	}
	if strings.HasPrefix(clean, "dict/") {
		name := strings.TrimPrefix(clean, "dict/")
		if name == "" || strings.Contains(name, "/") || path.Base(name) != name || !strings.HasSuffix(strings.ToLower(name), ".txt") {
			return "", "", fmt.Errorf("unsupported config asset path %q", fileName)
		}
		return clean, "dict/", nil
	}
	return "", "", fmt.Errorf("unsupported config asset path %q", fileName)
}
