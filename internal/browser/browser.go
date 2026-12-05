package browser

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// Options configures how the isolated headless browser instance is launched.
type Options struct {
	BrowserPath string
	Proxy       string
	Headless    bool
	UserAgent   string
}

// Instance manages an isolated Rod browser and its ephemeral profile directory.
type Instance struct {
	browser   *rod.Browser
	incognito *rod.Browser
	tempDir   string
	userAgent string
}

// Launch starts an isolated headless Chromium instance using a custom binary path,
// a detected system browser, or go-rod's auto-downloaded Chromium.
func Launch(ctx context.Context, opts Options) (*Instance, error) {
	tempDir, err := os.MkdirTemp("", "fennec-profile-*")
	if err != nil {
		return nil, fmt.Errorf("create temp profile dir: %w", err)
	}

	l := launcher.New().
		Context(ctx).
		Headless(opts.Headless).
		UserDataDir(tempDir).
		NoSandbox(true).
		Set("no-first-run").
		Set("no-default-browser-check").
		Set("disable-background-networking").
		Set("disable-extensions").
		Set("disable-sync").
		Set("disable-dev-shm-usage").
		Set("disable-gpu").
		Set("mute-audio")

	binPath := opts.BrowserPath
	if binPath == "" {
		if found, ok := launcher.LookPath(); ok {
			binPath = found
		}
	}
	if binPath != "" {
		l = l.Bin(binPath)
	}
	if opts.Proxy != "" {
		l = l.Proxy(opts.Proxy)
	}

	controlURL, err := l.Launch()
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("launch browser: %w", err)
	}

	b := rod.New().ControlURL(controlURL).Context(ctx)
	if err := b.Connect(); err != nil {
		l.Kill()
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("connect to browser CDP: %w", err)
	}

	incognito, err := b.Incognito()
	if err != nil {
		_ = b.Close()
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("create incognito context: %w", err)
	}

	return &Instance{
		browser:   b,
		incognito: incognito,
		tempDir:   tempDir,
		userAgent: opts.UserAgent,
	}, nil
}

// NewPage opens a fresh page inside the isolated incognito context with a standard viewport.
func (i *Instance) NewPage(ctx context.Context) (*rod.Page, error) {
	page, err := i.incognito.Context(ctx).Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return nil, fmt.Errorf("create page: %w", err)
	}

	if err := page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{
		Width:             1440,
		Height:            900,
		DeviceScaleFactor: 1,
	}); err != nil {
		_ = page.Close()
		return nil, fmt.Errorf("set viewport: %w", err)
	}

	if i.userAgent != "" {
		if err := page.SetUserAgent(&proto.NetworkSetUserAgentOverride{
			UserAgent: i.userAgent,
		}); err != nil {
			_ = page.Close()
			return nil, fmt.Errorf("set user agent: %w", err)
		}
	}

	return page, nil
}

// EffectiveUserAgent queries the browser's active User-Agent string.
func (i *Instance) EffectiveUserAgent(page *rod.Page) string {
	if i.userAgent != "" {
		return i.userAgent
	}
	res, err := page.Eval(`() => navigator.userAgent`)
	if err != nil {
		return ""
	}
	return res.Value.Str()
}

// Close tears down the incognito context, browser process, and temporary profile directory.
func (i *Instance) Close() error {
	var errs []error
	if i.incognito != nil {
		if err := i.incognito.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if i.browser != nil {
		if err := i.browser.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if i.tempDir != "" {
		if err := os.RemoveAll(i.tempDir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

