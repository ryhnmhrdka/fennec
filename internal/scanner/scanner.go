package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ryhnmhrdka/fennec/internal/browser"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

// ProgressFunc reports scan lifecycle milestones to the caller (e.g. CLI spinner).
type ProgressFunc func(stage, detail string)

// Config holds parameters for a single Fennec scan.
type Config struct {
	TargetURL   string
	OutputDir   string
	Timeout     time.Duration
	Proxy       string
	BrowserPath string
	UserAgent   string
	Offline     bool
	VTAPIKey    string
	OnProgress  ProgressFunc
	Collectors  []Collector
}

// NormalizeURL validates user input and prepends https:// if no scheme is given.
func NormalizeURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("target URL cannot be empty")
	}

	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q (only http and https are supported)", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("invalid URL %q: missing host", raw)
	}

	return parsed.String(), nil
}

// Run executes an isolated headless scan and writes forensic artifacts to disk.
func Run(ctx context.Context, cfg Config) (*models.ForensicReport, error) {
	targetURL, err := NormalizeURL(cfg.TargetURL)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()

	artifactDir := cfg.OutputDir
	if artifactDir == "" {
		artifactDir = filepath.Join("reports", fmt.Sprintf("scan_%d", start.Unix()))
	}
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return nil, fmt.Errorf("create artifact directory: %w", err)
	}

	emit := func(stage, detail string) {
		if cfg.OnProgress != nil {
			cfg.OnProgress(stage, detail)
		}
	}

	emit("browser", "Launching isolated browser context...")
	inst, err := browser.Launch(ctx, browser.Options{
		BrowserPath: cfg.BrowserPath,
		Proxy:       cfg.Proxy,
		Headless:    true,
		UserAgent:   cfg.UserAgent,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = inst.Close() }()

	page, err := inst.NewPage(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = page.Close() }()

	collectors := cfg.Collectors
	if len(collectors) == 0 {
		vtKey := cfg.VTAPIKey
		if vtKey == "" {
			vtKey = os.Getenv("FENNEC_VT_API_KEY")
		}
		collectors = []Collector{
			NewNetworkCollector(),
			NewProfilerCollector(),
			DOMCollector{},
			ScreenshotCollector{},
			SecurityCollector{},
			IntelCollector{Offline: cfg.Offline},
			VerdictCollector{VTAPIKey: vtKey, Offline: cfg.Offline},
		}
	}

	for _, c := range collectors {
		if err := c.Setup(ctx, page); err != nil {
			return nil, fmt.Errorf("setup collector %s: %w", c.Name(), err)
		}
	}

	emit("navigate", fmt.Sprintf("Navigating & rendering %s...", targetURL))
	p := page.Context(ctx)
	if err := p.Navigate(targetURL); err != nil {
		return nil, fmt.Errorf("navigate to %s: %w", targetURL, err)
	}
	if err := p.WaitLoad(); err != nil {
		return nil, fmt.Errorf("wait for page load: %w", err)
	}

	// Give client-side JS frameworks a brief settle window without blocking on persistent polling.
	idleCtx, idleCancel := context.WithTimeout(ctx, 3*time.Second)
	waitIdle := page.Context(idleCtx).WaitRequestIdle(400*time.Millisecond, nil, nil, nil)
	waitIdle()
	idleCancel()

	parsedTarget, _ := url.Parse(targetURL)
	report := &models.ForensicReport{
		Task: models.TaskInfo{
			URL:       targetURL,
			FinalURL:  targetURL,
			Method:    "GET",
			Time:      start.UTC(),
			UserAgent: inst.EffectiveUserAgent(p),
		},
		Page: models.PageInfo{
			Domain: parsedTarget.Hostname(),
		},
		Artifacts: models.ArtifactInfo{
			Directory: artifactDir,
		},
	}

	for _, c := range collectors {
		emit(c.Name(), fmt.Sprintf("Running %s collector...", c.Name()))
		if err := c.Collect(ctx, page, report, artifactDir); err != nil {
			return nil, fmt.Errorf("collector %s: %w", c.Name(), err)
		}
	}

	report.Task.DurationMs = time.Since(start).Milliseconds()

	emit("artifacts", "Writing forensic report...")
	if htmlPath, htmlErr := WriteHTMLReport(report, artifactDir); htmlErr == nil {
		report.Artifacts.HTML = htmlPath
	}

	reportPath := filepath.Join(artifactDir, "report.json")
	report.Artifacts.Report = reportPath

	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal report.json: %w", err)
	}
	if err := os.WriteFile(reportPath, append(encoded, '\n'), 0o644); err != nil {
		return nil, fmt.Errorf("write report.json: %w", err)
	}

	return report, nil
}

