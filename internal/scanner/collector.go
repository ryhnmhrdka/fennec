package scanner

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

// Collector defines the pluggable lifecycle for Fennec's forensic engines (Phases 1-5).
type Collector interface {
	Name() string
	Setup(ctx context.Context, page *rod.Page) error
	Collect(ctx context.Context, page *rod.Page, report *models.ForensicReport, artifactDir string) error
}

// DOMCollector extracts the post-JS rendered HTML and page metadata.
type DOMCollector struct{}

func (DOMCollector) Name() string { return "dom" }

func (DOMCollector) Setup(_ context.Context, _ *rod.Page) error { return nil }

func (DOMCollector) Collect(ctx context.Context, page *rod.Page, report *models.ForensicReport, artifactDir string) error {
	p := page.Context(ctx)

	info, err := p.Info()
	if err == nil && info != nil {
		report.Task.FinalURL = info.URL
		report.Page.Title = info.Title
		if parsed, parseErr := url.Parse(info.URL); parseErr == nil && parsed.Host != "" {
			report.Page.Domain = parsed.Hostname()
		}
	}

	if res, evalErr := p.Eval(`() => document.characterSet || ""`); evalErr == nil {
		report.Page.Charset = res.Value.Str()
	}

	html, err := p.HTML()
	if err != nil {
		return fmt.Errorf("extract rendered DOM: %w", err)
	}

	domPath := filepath.Join(artifactDir, "dom.html")
	if err := os.WriteFile(domPath, []byte(html), 0o644); err != nil {
		return fmt.Errorf("write dom.html: %w", err)
	}

	report.Page.DOMSizeBytes = len(html)
	report.Artifacts.DOM = domPath
	return nil
}

// ScreenshotCollector captures a full-page PNG screenshot of the rendered page.
type ScreenshotCollector struct{}

func (ScreenshotCollector) Name() string { return "screenshot" }

func (ScreenshotCollector) Setup(_ context.Context, _ *rod.Page) error { return nil }

func (ScreenshotCollector) Collect(ctx context.Context, page *rod.Page, report *models.ForensicReport, artifactDir string) error {
	p := page.Context(ctx)

	imgBytes, err := p.Screenshot(true, &proto.PageCaptureScreenshot{
		Format: proto.PageCaptureScreenshotFormatPng,
	})
	if err != nil {
		return fmt.Errorf("capture screenshot: %w", err)
	}

	shotPath := filepath.Join(artifactDir, "screenshot.png")
	if err := os.WriteFile(shotPath, imgBytes, 0o644); err != nil {
		return fmt.Errorf("write screenshot.png: %w", err)
	}

	report.Artifacts.Screenshot = shotPath
	return nil
}

