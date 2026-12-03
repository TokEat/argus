package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var baseManagedFiles = []string{
	"finger.yaml",
	"workflow.yaml",
	"dir.yaml",
	"pocs/",
}

type arsenalRow struct {
	ID       string `gorm:"primaryKey"`
	TenantID string `gorm:"default:'default';index"`
	Type     string `gorm:"index"`
	FileName string `gorm:"index"`
	Content  string `gorm:"type:text"`
	Hash     string
	State    string `gorm:"default:'Draft';index"`
	Version  int    `gorm:"default:1"`
}

func (arsenalRow) TableName() string { return "arsenals" }

type ExportSummary struct {
	ApprovedRows int
	ManagedFiles []string
	Warnings     []string
}

type DiffSummary struct {
	Added    []string
	Modified []string
	Deleted  []string
	Warnings []string
}

func (d DiffSummary) IsEmpty() bool {
	return len(d.Added)+len(d.Modified)+len(d.Deleted) == 0
}

type ApplyOptions struct {
	SeedDBPath string
	ConfigDir  string
	BackupRoot string
	Confirm    bool
}

type ApplySummary struct {
	ExportSummary
	Diff      DiffSummary
	BackupDir string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing command")
	}
	switch args[0] {
	case "diff":
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		fs.SetOutput(stderr)
		seedDB := fs.String("seed-db", "", "path to arsenal_seed.db")
		configDir := fs.String("config", filepath.Join("scanner", "common", "config"), "path to scanner config dir")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*seedDB) == "" {
			return errors.New("--seed-db is required")
		}
		diff, err := DiffSeedDBWithConfigDir(*seedDB, *configDir)
		if err != nil {
			return err
		}
		printDiff(stdout, diff)
		return nil
	case "export":
		fs := flag.NewFlagSet("export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		seedDB := fs.String("seed-db", "", "path to arsenal_seed.db")
		outDir := fs.String("out", "", "output staging config dir")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*seedDB) == "" || strings.TrimSpace(*outDir) == "" {
			return errors.New("--seed-db and --out are required")
		}
		summary, err := ExportSeedDBToConfigDir(*seedDB, *outDir)
		if err != nil {
			return err
		}
		printExportSummary(stdout, *outDir, summary)
		return nil
	case "apply":
		fs := flag.NewFlagSet("apply", flag.ContinueOnError)
		fs.SetOutput(stderr)
		seedDB := fs.String("seed-db", "", "path to arsenal_seed.db")
		configDir := fs.String("config", filepath.Join("scanner", "common", "config"), "path to scanner config dir")
		backupRoot := fs.String("backup-root", filepath.Join("data", "arsenal", "config-backups"), "backup root")
		yes := fs.Bool("yes", false, "confirm replacing managed config files")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*seedDB) == "" {
			return errors.New("--seed-db is required")
		}
		summary, err := ApplySeedDBToConfigDir(ApplyOptions{
			SeedDBPath: *seedDB,
			ConfigDir:  *configDir,
			BackupRoot: *backupRoot,
			Confirm:    *yes,
		})
		if err != nil {
			return err
		}
		printApplySummary(stdout, summary)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  go run ./tools/arsenal-sync diff --seed-db <path> --config scanner/common/config")
	fmt.Fprintln(w, "  go run ./tools/arsenal-sync export --seed-db <path> --out <staging-dir>")
	fmt.Fprintln(w, "  go run ./tools/arsenal-sync apply --seed-db <path> --config scanner/common/config --yes")
}

func printExportSummary(w io.Writer, outDir string, summary *ExportSummary) {
	fmt.Fprintf(w, "exported to %s\n", outDir)
	fmt.Fprintf(w, "approved managed rows: %d\n", summary.ApprovedRows)
	fmt.Fprintf(w, "managed files: %s\n", strings.Join(summary.ManagedFiles, ", "))
	for _, warning := range summary.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warning)
	}
}

func printDiff(w io.Writer, diff DiffSummary) {
	for _, warning := range diff.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warning)
	}
	if len(diff.Added)+len(diff.Modified)+len(diff.Deleted) == 0 {
		fmt.Fprintln(w, "no differences")
		return
	}
	for _, name := range diff.Added {
		fmt.Fprintf(w, "A %s\n", name)
	}
	for _, name := range diff.Modified {
		fmt.Fprintf(w, "M %s\n", name)
	}
	for _, name := range diff.Deleted {
		fmt.Fprintf(w, "D %s\n", name)
	}
}

func printApplySummary(w io.Writer, summary *ApplySummary) {
	fmt.Fprintf(w, "applied approved managed rows: %d\n", summary.ApprovedRows)
	if summary.BackupDir != "" {
		fmt.Fprintf(w, "backup: %s\n", summary.BackupDir)
	}
	printDiff(w, summary.Diff)
}

func ExportSeedDBToConfigDir(seedDBPath, outDir string) (*ExportSummary, error) {
	if strings.TrimSpace(seedDBPath) == "" {
		return nil, errors.New("seed db path is required")
	}
	if strings.TrimSpace(outDir) == "" {
		return nil, errors.New("output dir is required")
	}
	if err := ensureWritableOutputDir(outDir); err != nil {
		return nil, err
	}

	rows, err := loadApprovedArsenals(seedDBPath)
	if err != nil {
		return nil, err
	}

	summary, err := writeRowsToConfigDir(rows, outDir)
	if err != nil {
		_ = os.RemoveAll(outDir)
		return nil, err
	}
	return summary, nil
}

func DiffSeedDBWithConfigDir(seedDBPath, configDir string) (DiffSummary, error) {
	if strings.TrimSpace(configDir) == "" {
		configDir = filepath.Join("scanner", "common", "config")
	}
	stagingRoot, err := os.MkdirTemp("", "arsenal-sync-diff-*")
	if err != nil {
		return DiffSummary{}, fmt.Errorf("create diff staging dir: %w", err)
	}
	defer os.RemoveAll(stagingRoot)

	stagingDir := filepath.Join(stagingRoot, "config")
	summary, err := ExportSeedDBToConfigDir(seedDBPath, stagingDir)
	if err != nil {
		return DiffSummary{}, err
	}
	diff, err := compareConfigDirs(stagingDir, configDir, summary.ManagedFiles)
	if err != nil {
		return DiffSummary{}, err
	}
	diff.Warnings = append(diff.Warnings, summary.Warnings...)
	return diff, nil
}

func ApplySeedDBToConfigDir(opts ApplyOptions) (*ApplySummary, error) {
	if !opts.Confirm {
		return nil, errors.New("refusing to apply without --yes")
	}
	if strings.TrimSpace(opts.ConfigDir) == "" {
		opts.ConfigDir = filepath.Join("scanner", "common", "config")
	}
	if strings.TrimSpace(opts.BackupRoot) == "" {
		opts.BackupRoot = filepath.Join("data", "arsenal", "config-backups")
	}
	if err := validateBackupRoot(opts.ConfigDir, opts.BackupRoot); err != nil {
		return nil, err
	}

	stagingRoot, err := os.MkdirTemp("", "arsenal-sync-apply-*")
	if err != nil {
		return nil, fmt.Errorf("create apply staging dir: %w", err)
	}
	defer os.RemoveAll(stagingRoot)

	stagingDir := filepath.Join(stagingRoot, "config")
	exportSummary, err := ExportSeedDBToConfigDir(opts.SeedDBPath, stagingDir)
	if err != nil {
		return nil, err
	}
	diff, err := compareConfigDirs(stagingDir, opts.ConfigDir, exportSummary.ManagedFiles)
	if err != nil {
		return nil, err
	}
	if diff.IsEmpty() {
		return &ApplySummary{
			ExportSummary: *exportSummary,
			Diff:          diff,
		}, nil
	}
	backupDir, err := backupConfigDir(opts.ConfigDir, opts.BackupRoot)
	if err != nil {
		return nil, err
	}
	if err := activateConfigDir(stagingDir, opts.ConfigDir, exportSummary.ManagedFiles); err != nil {
		return nil, err
	}
	return &ApplySummary{
		ExportSummary: *exportSummary,
		Diff:          diff,
		BackupDir:     backupDir,
	}, nil
}

func loadApprovedArsenals(seedDBPath string) ([]arsenalRow, error) {
	info, err := os.Stat(seedDBPath)
	if err != nil {
		return nil, fmt.Errorf("stat seed db: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("seed db path is a directory: %s", seedDBPath)
	}
	database, err := gorm.Open(sqlite.Open(seedDBPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("open seed db: %w", err)
	}
	sqlDB, err := database.DB()
	if err != nil {
		return nil, fmt.Errorf("get seed db handle: %w", err)
	}

	var rows []arsenalRow
	if err := database.
		Where("state = ?", "Approved").
		Order("type, file_name, version, id").
		Find(&rows).Error; err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("query approved arsenals: %w", err)
	}
	if err := sqlDB.Close(); err != nil {
		return nil, fmt.Errorf("close seed db: %w", err)
	}
	return rows, nil
}

func writeRowsToConfigDir(rows []arsenalRow, outDir string) (*ExportSummary, error) {
	if err := os.MkdirAll(filepath.Join(outDir, "pocs"), 0o755); err != nil {
		return nil, fmt.Errorf("create pocs dir: %w", err)
	}

	scalarRows := map[string]arsenalRow{}
	approvedRows := 0
	wroteActiveFingerprints := false
	wroteDict := false
	wroteSubdomains := false
	warnings := []string{}
	for _, row := range rows {
		typ := canonicalArsenalType(row.Type)
		switch typ {
		case "finger", "workflow", "dir":
			target, ok := scalarTargetName(typ, row.FileName)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("ignored unsupported %s file %q", typ, row.FileName))
				continue
			}
			scalarRows[target] = row
		case "active_fingerprint":
			name, err := safePocFileName(row.FileName)
			if err != nil {
				return nil, err
			}
			if err := writeValidatedFile(filepath.Join(outDir, "active-fingerprints", name), []byte(row.Content)); err != nil {
				return nil, err
			}
			approvedRows++
			wroteActiveFingerprints = true
		case "poc":
			name, err := safePocFileName(row.FileName)
			if err != nil {
				return nil, err
			}
			if err := writeValidatedFile(filepath.Join(outDir, "pocs", name), []byte(row.Content)); err != nil {
				return nil, err
			}
			approvedRows++
		case "poc_asset":
			rel, err := safePocAssetPath(row.FileName)
			if err != nil {
				return nil, err
			}
			if err := writeFile(filepath.Join(outDir, "pocs", filepath.FromSlash(rel)), []byte(row.Content)); err != nil {
				return nil, err
			}
			approvedRows++
		case "config_asset":
			rel, root, err := safeConfigAssetPath(row.FileName)
			if err != nil {
				return nil, err
			}
			if err := writeFile(filepath.Join(outDir, filepath.FromSlash(rel)), []byte(row.Content)); err != nil {
				return nil, err
			}
			approvedRows++
			if root == "dict/" {
				wroteDict = true
			}
			if root == "subdomains.txt" {
				wroteSubdomains = true
			}
		default:
			continue
		}
	}

	for typ, target := range map[string]string{"finger": "finger.yaml", "workflow": "workflow.yaml", "dir": "dir.yaml"} {
		row, ok := scalarRows[target]
		if !ok {
			return nil, fmt.Errorf("approved %s rule %s not found in seed db", typ, target)
		}
		if err := writeValidatedFile(filepath.Join(outDir, target), []byte(row.Content)); err != nil {
			return nil, err
		}
		approvedRows++
	}

	managedFiles := append([]string(nil), baseManagedFiles...)
	if wroteActiveFingerprints {
		managedFiles = append(managedFiles, "active-fingerprints/")
	}
	if wroteDict {
		managedFiles = append(managedFiles, "dict/")
	} else {
		warnings = append(warnings, "seed db has no dict/*.txt config assets; existing dict/ will be preserved on apply")
	}
	if wroteSubdomains {
		managedFiles = append(managedFiles, "subdomains.txt")
	} else {
		warnings = append(warnings, "seed db has no subdomains.txt config asset; existing subdomains.txt will be preserved on apply")
	}

	sort.Strings(managedFiles)
	return &ExportSummary{
		ApprovedRows: approvedRows,
		ManagedFiles: managedFiles,
		Warnings:     warnings,
	}, nil
}

func scalarTargetName(typ, fileName string) (string, bool) {
	expected := typ + ".yaml"
	if typ == "finger" {
		expected = "finger.yaml"
	}
	clean := strings.TrimSpace(fileName)
	return expected, clean == expected
}

func ensureWritableOutputDir(outDir string) error {
	if _, err := os.Stat(outDir); err == nil {
		return fmt.Errorf("output dir must not already exist: %s", outDir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat output dir: %w", err)
	}
	return os.MkdirAll(outDir, 0o755)
}

func compareConfigDirs(expectedDir, currentDir string, managedFiles []string) (DiffSummary, error) {
	expected, err := collectManagedFiles(expectedDir, managedFiles)
	if err != nil {
		return DiffSummary{}, fmt.Errorf("collect expected files: %w", err)
	}
	current, err := collectManagedFiles(currentDir, managedFiles)
	if err != nil {
		return DiffSummary{}, fmt.Errorf("collect current files: %w", err)
	}

	diff := DiffSummary{}
	for name, expectedHash := range expected {
		currentHash, ok := current[name]
		if !ok {
			diff.Added = append(diff.Added, name)
			continue
		}
		if currentHash != expectedHash {
			diff.Modified = append(diff.Modified, name)
		}
	}
	for name := range current {
		if _, ok := expected[name]; !ok {
			diff.Deleted = append(diff.Deleted, name)
		}
	}
	sort.Strings(diff.Added)
	sort.Strings(diff.Modified)
	sort.Strings(diff.Deleted)
	return diff, nil
}
