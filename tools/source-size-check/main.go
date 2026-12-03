package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	goLineLimit    = 800
	tsLineLimit    = 700
	tsMaxLineRunes = 600
)

type finding struct {
	Path   string
	Lines  int
	Reason string
}

type scanResult struct {
	Violations       []finding
	BaselineWarnings []finding
}

type scanOptions struct {
	MaxBaselineEntries int
}

func main() {
	root := flag.String("root", ".", "repository root")
	baselinePath := flag.String("baseline", ".source-size-baseline", "baseline file")
	maxBaselineEntries := flag.Int("max-baseline-entries", -1, "maximum allowed baseline exception entries (-1 disables cap)")
	flag.Parse()

	baseline, err := loadBaseline(*baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-size-check: %v\n", err)
		os.Exit(2)
	}
	result, err := scanWithOptions(*root, baseline, scanOptions{
		MaxBaselineEntries: *maxBaselineEntries,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "source-size-check: %v\n", err)
		os.Exit(2)
	}
	for _, item := range result.BaselineWarnings {
		fmt.Printf("WARN %s: %d lines (%s)\n", item.Path, item.Lines, item.Reason)
	}
	for _, item := range result.Violations {
		fmt.Printf("FAIL %s: %d lines (%s)\n", item.Path, item.Lines, item.Reason)
	}
	if len(result.Violations) > 0 {
		os.Exit(1)
	}
	fmt.Printf("source-size-check: PASS (%d baseline exceptions)\n", len(result.BaselineWarnings))
}

func scan(root string, baseline map[string]int) (scanResult, error) {
	return scanWithOptions(root, baseline, scanOptions{MaxBaselineEntries: -1})
}

func scanWithOptions(root string, baseline map[string]int, opts scanOptions) (scanResult, error) {
	result := scanResult{}
	if opts.MaxBaselineEntries >= 0 && len(baseline) > opts.MaxBaselineEntries {
		result.Violations = append(result.Violations, finding{
			Path:   ".source-size-baseline",
			Lines:  len(baseline),
			Reason: fmt.Sprintf("baseline contains %d entries (max allowed %d)", len(baseline), opts.MaxBaselineEntries),
		})
	}
	seenBaseline := make(map[string]bool, len(baseline))
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if rel != "." && excludedDir(rel, entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		limit, maxLineRunes, tracked := sourceLimit(rel)
		if !tracked {
			return nil
		}
		lines, longestLineNo, longestLineRunes, err := inspectFile(path)
		if err != nil {
			return err
		}
		if maxLineRunes > 0 && longestLineRunes > maxLineRunes {
			result.Violations = append(result.Violations, finding{
				Path:   rel,
				Lines:  lines,
				Reason: fmt.Sprintf("line %d has %d chars (exceeds max single-line length %d)", longestLineNo, longestLineRunes, maxLineRunes),
			})
		}
		cap, hasBaseline := baseline[rel]
		if hasBaseline {
			seenBaseline[rel] = true
		}
		switch {
		case hasBaseline && lines <= limit:
			result.Violations = append(result.Violations, finding{rel, lines, fmt.Sprintf("within threshold %d; remove stale baseline %d", limit, cap)})
		case hasBaseline && lines > cap:
			result.Violations = append(result.Violations, finding{rel, lines, fmt.Sprintf("exceeds baseline %d", cap)})
		case hasBaseline && lines < cap:
			result.Violations = append(result.Violations, finding{rel, lines, fmt.Sprintf("below baseline %d; tighten ceiling to %d", cap, lines)})
		case hasBaseline && lines > limit:
			result.BaselineWarnings = append(result.BaselineWarnings, finding{rel, lines, fmt.Sprintf("temporary baseline %d; threshold %d", cap, limit)})
		case !hasBaseline && lines > limit:
			result.Violations = append(result.Violations, finding{rel, lines, fmt.Sprintf("exceeds threshold %d", limit)})
		}
		return nil
	})
	if err == nil {
		for rel, cap := range baseline {
			if !seenBaseline[rel] {
				result.Violations = append(result.Violations, finding{rel, 0, fmt.Sprintf("missing file; remove stale baseline %d", cap)})
			}
		}
	}
	sort.Slice(result.Violations, func(i, j int) bool { return result.Violations[i].Path < result.Violations[j].Path })
	sort.Slice(result.BaselineWarnings, func(i, j int) bool { return result.BaselineWarnings[i].Path < result.BaselineWarnings[j].Path })
	return result, err
}

func excludedDir(rel, name string) bool {
	switch name {
	case ".git", ".worktrees", "node_modules", "generated", "dist", "release", "bin", "data", "datas", "runtime":
		return true
	}
	return rel == "scanner/lib" || strings.HasPrefix(rel, "scanner/lib/")
}

func sourceLimit(rel string) (lineLimit int, maxLineRunes int, tracked bool) {
	if strings.HasSuffix(rel, ".pb.go") {
		return 0, 0, false
	}
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go":
		return goLineLimit, 0, true
	case ".ts", ".tsx":
		return tsLineLimit, tsMaxLineRunes, true
	default:
		return 0, 0, false
	}
}

func inspectFile(path string) (lines int, longestLineNo int, longestLineRunes int, err error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines++
		n := utf8.RuneCountInString(scanner.Text())
		if n > longestLineRunes {
			longestLineRunes = n
			longestLineNo = lines
		}
	}
	return lines, longestLineNo, longestLineRunes, scanner.Err()
}

func loadBaseline(path string) (map[string]int, error) {
	baseline := map[string]int{}
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return baseline, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid baseline line %q", line)
		}
		limit, err := strconv.Atoi(parts[1])
		if err != nil || limit <= 0 {
			return nil, fmt.Errorf("invalid baseline limit in %q", line)
		}
		baseline[filepath.ToSlash(parts[0])] = limit
	}
	return baseline, scanner.Err()
}
