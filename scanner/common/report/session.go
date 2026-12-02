// Package report renders the standalone CLI's authoritative, offline HTML
// report from the same structured findings that are written to result.txt.
package report

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TokEat/argus/scanner/structs"
)

const SchemaVersion = "argus.cli-report/v1"

const (
	categoryAssets          = "assets"
	categoryServices        = "services"
	categoryWeb             = "web"
	categoryFingerprints    = "fingerprints"
	categoryVulnerabilities = "vulnerabilities"
	categoryOther           = "other"
)

var categoryOrder = []string{
	categoryAssets,
	categoryServices,
	categoryWeb,
	categoryFingerprints,
	categoryVulnerabilities,
	categoryOther,
}

// Options identifies one CLI run and its two output artifacts. SourceFile is
// metadata only: the HTML renderer never parses or mutates result.txt.
type Options struct {
	Path       string
	RunID      string
	Targets    []string
	SourceFile string
	StartedAt  time.Time
}

// Summary records scan/report lifecycle state. The CLI's process-wide terminal
// status remains the exit code and machine run_summary because stdout or the
// result sink can still fail after this offline artifact is published.
type Summary struct {
	Status     string
	FinishedAt time.Time
	Plan       PlanSummary
}

type Counts struct {
	Records           int
	Assets            int
	Services          int
	Web               int
	Fingerprints      int
	FingerprintEvents int
	Vulnerabilities   int
	Other             int
	Critical          int
	High              int
	Medium            int
	Low               int
	Info              int
	Unknown           int
}

// Session is a run-scoped, concurrency-safe report collector. Findings are
// rendered into category-specific temporary spools so large runs do not retain
// complete request and response evidence in memory. Owner-only mode is applied
// where the host filesystem supports POSIX permissions.
type Session struct {
	mu sync.Mutex

	options      Options
	nonce        string
	spools       map[string]*os.File
	paths        map[string]string
	counts       Counts
	nextID       uint64
	fingerprints *fingerprintCollector

	firstErr error
	finished bool
	aborted  bool
}

type reportItem struct {
	ID            string
	Category      string
	Type          string
	TypeLabel     string
	Endpoint      string
	Link          string
	IP            string
	Port          string
	Transport     string
	Protocol      string
	Status        string
	Title         string
	Certificate   string
	Location      string
	Fingerprints  []string
	Details       string
	Fingerprint   *fingerprintView
	Vulnerability *vulnerabilityView
}

type vulnerabilityView struct {
	Engine        string
	Name          string
	TemplateID    string
	Severity      string
	SeverityClass string
	Target        string
	Link          string
	Description   string
	Impact        string
	Remediation   string
	Authors       string
	Tags          string
	Matcher       string
	Additional    string
	Extracted     []string
	References    []linkView
	Metadata      string
	Exchanges     []exchangeView
}

type exchangeView struct {
	Label    string
	Request  string
	Response string
}

type linkView struct {
	Label string
	URL   string
}

// NewSession creates per-run temporary spools next to the final report. The
// final HTML is written atomically by Finish.
func NewSession(options Options) (*Session, error) {
	options.Path = strings.TrimSpace(options.Path)
	options.RunID = strings.TrimSpace(options.RunID)
	options.SourceFile = strings.TrimSpace(options.SourceFile)
	if options.Path == "" {
		return nil, errors.New("report path is required")
	}
	extension := strings.ToLower(filepath.Ext(options.Path))
	if extension != ".html" && extension != ".htm" {
		return nil, errors.New("report path must use the .html or .htm extension")
	}
	if options.RunID == "" || len(options.RunID) > 256 || strings.ContainsAny(options.RunID, "\r\n\x00") {
		return nil, errors.New("report run id is invalid")
	}
	if pathsEqual(options.Path, options.SourceFile) {
		return nil, errors.New("report path must differ from the result file")
	}
	if options.StartedAt.IsZero() {
		options.StartedAt = time.Now()
	}
	options.StartedAt = options.StartedAt.UTC()
	options.Targets = cleanValues(options.Targets)

	directory := filepath.Dir(options.Path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return nil, fmt.Errorf("create report directory: %w", err)
	}
	nonce, err := newNonce()
	if err != nil {
		return nil, fmt.Errorf("create report CSP nonce: %w", err)
	}
	session := &Session{
		options:      options,
		nonce:        nonce,
		spools:       make(map[string]*os.File, len(categoryOrder)),
		paths:        make(map[string]string, len(categoryOrder)),
		fingerprints: newFingerprintCollector(),
	}
	for _, category := range categoryOrder {
		file, createErr := os.CreateTemp(directory, ".argus-report-"+category+"-*.part")
		if createErr != nil {
			_ = session.cleanupLocked()
			return nil, fmt.Errorf("create report %s spool: %w", category, createErr)
		}
		if chmodErr := protectReportFile(file.Name()); chmodErr != nil {
			_ = file.Close()
			_ = os.Remove(file.Name())
			_ = session.cleanupLocked()
			return nil, fmt.Errorf("protect report %s spool: %w", category, chmodErr)
		}
		session.spools[category] = file
		session.paths[category] = file.Name()
	}
	return session, nil
}

// Observe records one scanner finding. I/O errors are retained and surfaced by
// Finish so legacy output call sites do not need to change their signatures.
func (s *Session) Observe(message structs.OutputMessage) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished || s.aborted || s.firstErr != nil {
		return
	}
	if message.Type == "Finger" || message.Type == "Active-Finger" {
		if observations := s.fingerprints.Add(message); observations > 0 {
			s.counts.FingerprintEvents += observations
			return
		}
	}
	item := normalizeMessage(message)
	file := s.spools[item.Category]
	if file == nil {
		s.firstErr = fmt.Errorf("report category %q is unavailable", item.Category)
		return
	}
	s.nextID++
	item.ID = fmt.Sprintf("record-%d", s.nextID)
	if err := itemHTMLTemplate.Execute(file, item); err != nil {
		s.firstErr = fmt.Errorf("render report item: %w", err)
		return
	}
	s.counts.add(item)
}

// Finish closes the spools and atomically publishes one self-contained report.
func (s *Session) Finish(summary Summary) (result error) {
	if s == nil {
		return errors.New("report session is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return errors.New("report session already finished")
	}
	if s.aborted {
		return errors.New("report session was aborted")
	}
	s.finished = true

	if summary.Status != "completed" && summary.Status != "failed" && summary.Status != "canceled" {
		return s.preserveEvidenceLocked(fmt.Errorf("invalid report status %q", summary.Status))
	}
	if summary.FinishedAt.IsZero() {
		summary.FinishedAt = time.Now()
	}
	summary.FinishedAt = summary.FinishedAt.UTC()
	if summary.FinishedAt.Before(s.options.StartedAt) {
		return s.preserveEvidenceLocked(errors.New("report finish time precedes start time"))
	}
	if s.firstErr != nil {
		return s.preserveEvidenceLocked(s.firstErr)
	}
	if err := s.flushFingerprintsLocked(); err != nil {
		return s.preserveEvidenceLocked(err)
	}
	for _, category := range categoryOrder {
		file := s.spools[category]
		if err := file.Sync(); err != nil {
			return s.preserveEvidenceLocked(fmt.Errorf("sync report %s spool: %w", category, err))
		}
		if err := file.Close(); err != nil {
			return s.preserveEvidenceLocked(fmt.Errorf("close report %s spool: %w", category, err))
		}
		s.spools[category] = nil
	}
	if err := s.renderLocked(summary); err != nil {
		return s.preserveEvidenceLocked(err)
	}
	return s.cleanupLocked()
}

func (s *Session) flushFingerprintsLocked() error {
	file := s.spools[categoryFingerprints]
	if file == nil {
		return fmt.Errorf("report category %q is unavailable", categoryFingerprints)
	}
	for _, item := range s.fingerprints.Items() {
		s.nextID++
		item.ID = fmt.Sprintf("record-%d", s.nextID)
		if err := itemHTMLTemplate.Execute(file, item); err != nil {
			return fmt.Errorf("render fingerprint report item: %w", err)
		}
		s.counts.add(item)
	}
	return nil
}

// Abort discards temporary spools. It is safe to defer after NewSession.
func (s *Session) Abort() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished || s.aborted {
		return nil
	}
	s.aborted = true
	return s.cleanupLocked()
}

func (s *Session) renderLocked(summary Summary) (result error) {
	directory := filepath.Dir(s.options.Path)
	temp, err := os.CreateTemp(directory, ".argus-report-final-*.html.part")
	if err != nil {
		return fmt.Errorf("create final report: %w", err)
	}
	tempPath := temp.Name()
	tempClosed := false
	defer func() {
		if !tempClosed {
			result = errors.Join(result, temp.Close())
		}
		if err := os.Remove(tempPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, fmt.Errorf("remove report staging file %s: %w", tempPath, err))
		}
	}()
	if err := protectReportFile(temp.Name()); err != nil {
		return fmt.Errorf("protect final report: %w", err)
	}
	view := pageView{
		SchemaVersion: SchemaVersion,
		RunID:         s.options.RunID,
		Targets:       append([]string(nil), s.options.Targets...),
		SourceFile:    s.options.SourceFile,
		StartedAt:     formatTime(s.options.StartedAt),
		FinishedAt:    formatTime(summary.FinishedAt),
		Duration:      summary.FinishedAt.Sub(s.options.StartedAt).Round(time.Millisecond).String(),
		Status:        summary.Status,
		StatusLabel:   statusLabel(summary.Status),
		Counts:        s.counts,
		Plan:          summary.Plan,
		Nonce:         s.nonce,
	}
	if err := pageHeaderTemplate.Execute(temp, view); err != nil {
		return fmt.Errorf("render report header: %w", err)
	}
	for _, category := range categoryOrder {
		section := sectionFor(category, s.counts)
		if err := sectionHeaderTemplate.Execute(temp, section); err != nil {
			return fmt.Errorf("render report %s section: %w", category, err)
		}
		if section.Count == 0 {
			if err := emptySectionTemplate.Execute(temp, section); err != nil {
				return fmt.Errorf("render empty report %s section: %w", category, err)
			}
		} else {
			spool, openErr := os.Open(s.paths[category])
			if openErr != nil {
				return fmt.Errorf("open report %s spool: %w", category, openErr)
			}
			_, copyErr := io.Copy(temp, spool)
			closeErr := spool.Close()
			if copyErr != nil {
				return fmt.Errorf("copy report %s spool: %w", category, copyErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close report %s reader: %w", category, closeErr)
			}
		}
		if _, err := io.WriteString(temp, "</div></section>\n"); err != nil {
			return fmt.Errorf("finish report %s section: %w", category, err)
		}
	}
	if err := pageFooterTemplate.Execute(temp, view); err != nil {
		return fmt.Errorf("render report footer: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync final report: %w", err)
	}
	closeErr := temp.Close()
	tempClosed = true
	if closeErr != nil {
		return fmt.Errorf("close final report: %w", closeErr)
	}
	// A same-directory hard link is an atomic, no-overwrite publication. Unlike
	// Stat followed by Rename, two concurrent runs cannot replace each other's
	// authoritative report on Unix.
	if err := os.Link(tempPath, s.options.Path); err != nil {
		return fmt.Errorf("publish final report: %w", err)
	}
	return nil
}

func (s *Session) cleanupLocked() error {
	var result error
	for _, category := range categoryOrder {
		if file := s.spools[category]; file != nil {
			result = errors.Join(result, file.Close())
			s.spools[category] = nil
		}
		if path := s.paths[category]; path != "" {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				result = errors.Join(result, err)
			}
		}
	}
	return result
}

func (s *Session) preserveEvidenceLocked(cause error) error {
	var closeErr error
	paths := make([]string, 0, len(categoryOrder))
	for _, category := range categoryOrder {
		if file := s.spools[category]; file != nil {
			closeErr = errors.Join(closeErr, file.Sync(), file.Close())
			s.spools[category] = nil
		}
		path := s.paths[category]
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			paths = append(paths, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			closeErr = errors.Join(closeErr, err)
		}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return errors.Join(cause, closeErr)
	}
	return errors.Join(
		cause,
		closeErr,
		fmt.Errorf("report evidence preserved for recovery: %s", strings.Join(paths, ", ")),
	)
}

func newNonce() (string, error) {
	value := make([]byte, 18)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(value), nil
}

func formatTime(value time.Time) string {
	return value.Local().Format("2006-01-02 15:04:05 MST")
}

func statusLabel(value string) string {
	switch value {
	case "completed":
		return "扫描完成"
	case "canceled":
		return "扫描已取消"
	default:
		return "扫描失败"
	}
}
