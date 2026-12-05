package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

// ProfilerCollector implements Engine 4 (The Profiler):
// Console & exception capture, non-standard window.* globals, outbound links/forms,
// and Wappalyzer-style tech stack fingerprinting.
type ProfilerCollector struct {
	mu           sync.Mutex
	console      []models.ConsoleEntry
	listenCancel context.CancelFunc
	listenDone   chan struct{}
}

// NewProfilerCollector creates an initialized ProfilerCollector.
func NewProfilerCollector() *ProfilerCollector {
	return &ProfilerCollector{}
}

func (p *ProfilerCollector) Name() string { return "profiler" }

// Setup enables CDP Runtime events to capture console output and uncaught exceptions.
func (p *ProfilerCollector) Setup(ctx context.Context, page *rod.Page) error {
	if err := (proto.RuntimeEnable{}).Call(page.Context(ctx)); err != nil {
		return fmt.Errorf("enable CDP runtime: %w", err)
	}

	listenCtx, cancel := context.WithCancel(ctx)
	p.listenCancel = cancel
	p.listenDone = make(chan struct{})

	wait := page.Context(listenCtx).EachEvent(
		func(e *proto.RuntimeConsoleAPICalled) {
			p.onConsoleAPI(e)
		},
		func(e *proto.RuntimeExceptionThrown) {
			p.onException(e)
		},
	)

	go func() {
		defer close(p.listenDone)
		wait()
	}()

	return nil
}

func (p *ProfilerCollector) onConsoleAPI(e *proto.RuntimeConsoleAPICalled) {
	parts := make([]string, 0, len(e.Args))
	for _, arg := range e.Args {
		if arg.Value.Raw() != nil {
			parts = append(parts, arg.Value.Str())
		} else if arg.Description != "" {
			parts = append(parts, arg.Description)
		}
	}

	var srcURL string
	var line int
	if e.StackTrace != nil && len(e.StackTrace.CallFrames) > 0 {
		srcURL = e.StackTrace.CallFrames[0].URL
		line = e.StackTrace.CallFrames[0].LineNumber + 1
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.console = append(p.console, models.ConsoleEntry{
		Type:      string(e.Type),
		Text:      strings.Join(parts, " "),
		URL:       srcURL,
		Line:      line,
		Timestamp: time.UnixMilli(int64(e.Timestamp)).UTC(),
	})
}

func (p *ProfilerCollector) onException(e *proto.RuntimeExceptionThrown) {
	text := e.ExceptionDetails.Text
	if e.ExceptionDetails.Exception != nil && e.ExceptionDetails.Exception.Description != "" {
		text = e.ExceptionDetails.Exception.Description
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.console = append(p.console, models.ConsoleEntry{
		Type:      "exception",
		Text:      text,
		URL:       e.ExceptionDetails.URL,
		Line:      e.ExceptionDetails.LineNumber + 1,
		Timestamp: time.UnixMilli(int64(e.Timestamp)).UTC(),
	})
}

// Collect finalizes console capture, extracts window.* globals, outbound links,
// form actions, and runs tech stack fingerprinting.
func (p *ProfilerCollector) Collect(ctx context.Context, page *rod.Page, report *models.ForensicReport, _ string) error {
	if p.listenCancel != nil {
		p.listenCancel()
	}
	if p.listenDone != nil {
		<-p.listenDone
	}

	if report.Data == nil {
		report.Data = &models.DataInfo{}
	}
	if report.Lists == nil {
		report.Lists = &models.ListsInfo{}
	}

	p.mu.Lock()
	if len(p.console) > 0 {
		report.Data.Console = append([]models.ConsoleEntry(nil), p.console...)
	}
	p.mu.Unlock()

	rodPage := page.Context(ctx)

	// 1. Extract non-standard window.* globals via clean iframe baseline diff
	if globals := extractWindowGlobals(rodPage); len(globals) > 0 {
		report.Data.Globals = globals
	}

	// 2. Extract outbound links & form actions
	links, forms := extractLinksAndForms(rodPage, report.Page.Domain)
	if len(links) > 0 {
		report.Lists.Links = links
	}
	if len(forms) > 0 {
		report.Data.Forms = forms
	}

	// 3. Tech stack fingerprinting across headers, DOM, URLs, and globals
	var domHTML string
	if report.Artifacts.DOM != "" {
		if b, err := os.ReadFile(report.Artifacts.DOM); err == nil {
			domHTML = string(b)
		}
	}
	report.Lists.Technologies = detectTechnologies(report, domHTML)

	return nil
}

func extractWindowGlobals(page *rod.Page) []models.JSGlobal {
	res, err := page.Eval(`() => {
		const baseline = new Set();
		try {
			const frame = document.createElement("iframe");
			frame.style.display = "none";
			(document.body || document.documentElement).appendChild(frame);
			if (frame.contentWindow) {
				for (const k of Object.getOwnPropertyNames(frame.contentWindow)) {
					baseline.add(k);
				}
			}
			frame.remove();
		} catch (_) {}

		const out = [];
		const names = Object.getOwnPropertyNames(window);
		for (const name of names) {
			if (baseline.has(name)) continue;
			if (out.length >= 200) break;
			try {
				const val = window[name];
				const t = val === null ? "null" : typeof val;
				let preview = "";
				if (t === "string" || t === "number" || t === "boolean") {
					preview = String(val);
				} else if (t === "object") {
					try {
						preview = JSON.stringify(val);
					} catch (_) {
						preview = "[object]";
					}
				}
				if (preview && preview.length > 160) {
					preview = preview.slice(0, 157) + "...";
				}
				out.push({ name, type: t, value: preview });
			} catch (_) {
				out.push({ name, type: "restricted", value: "" });
			}
		}
		return JSON.stringify(out);
	}`)
	if err != nil {
		return nil
	}

	var globals []models.JSGlobal
	if err := json.Unmarshal([]byte(res.Value.Str()), &globals); err != nil {
		return nil
	}
	return globals
}

func extractLinksAndForms(page *rod.Page, primaryDomain string) ([]string, []models.FormInfo) {
	res, err := page.Eval(`() => {
		const links = [];
		for (const a of document.querySelectorAll("a[href]")) {
			if (a.href) links.push(a.href);
		}
		const forms = [];
		for (const f of document.querySelectorAll("form")) {
			forms.push({
				action: f.action || window.location.href,
				method: (f.method || "GET").toUpperCase()
			});
		}
		return JSON.stringify({ links, forms });
	}`)
	if err != nil {
		return nil, nil
	}

	var payload struct {
		Links []string          `json:"links"`
		Forms []models.FormInfo `json:"forms"`
	}
	if err := json.Unmarshal([]byte(res.Value.Str()), &payload); err != nil {
		return nil, nil
	}

	linkSet := make(map[string]struct{})
	for _, raw := range payload.Links {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		if primaryDomain != "" && strings.EqualFold(parsed.Hostname(), primaryDomain) {
			continue
		}
		linkSet[raw] = struct{}{}
	}

	return sortedKeys(linkSet), payload.Forms
}

func detectTechnologies(report *models.ForensicReport, domHTML string) []string {
	techSet := make(map[string]struct{})
	lowerDOM := strings.ToLower(domHTML)

	globalSet := make(map[string]struct{})
	var allHeaders []map[string]string
	var allURLs []string

	if report.Data != nil {
		for _, g := range report.Data.Globals {
			globalSet[g.Name] = struct{}{}
		}
		for _, tx := range report.Data.Requests {
			allURLs = append(allURLs, strings.ToLower(tx.URL))
			if len(tx.ResponseHeaders) > 0 {
				allHeaders = append(allHeaders, tx.ResponseHeaders)
			}
		}
	}

	hasHeader := func(key, substr string) bool {
		for _, h := range allHeaders {
			for k, v := range h {
				if strings.EqualFold(k, key) {
					if substr == "" || strings.Contains(strings.ToLower(v), substr) {
						return true
					}
				}
			}
		}
		return false
	}

	hasURL := func(substr string) bool {
		for _, u := range allURLs {
			if strings.Contains(u, substr) {
				return true
			}
		}
		return false
	}

	hasGlobal := func(names ...string) bool {
		for _, n := range names {
			if _, ok := globalSet[n]; ok {
				return true
			}
		}
		return false
	}

	// CDNs & Web Servers
	if hasHeader("cf-ray", "") || hasHeader("server", "cloudflare") {
		techSet["Cloudflare"] = struct{}{}
	}
	if hasHeader("x-served-by", "cache-") || hasHeader("via", "varnish") && hasHeader("x-fastly-request-id", "") {
		techSet["Fastly"] = struct{}{}
	}
	if hasHeader("x-amz-cf-id", "") || hasHeader("via", "cloudfront") {
		techSet["Amazon CloudFront"] = struct{}{}
	}
	if hasHeader("x-vercel-id", "") || hasHeader("server", "vercel") {
		techSet["Vercel"] = struct{}{}
	}
	if hasHeader("server", "nginx") {
		techSet["nginx"] = struct{}{}
	}
	if hasHeader("server", "apache") {
		techSet["Apache"] = struct{}{}
	}

	// Frameworks & Libraries
	if hasGlobal("__NEXT_DATA__", "__next_f") || strings.Contains(lowerDOM, "/_next/static") || hasHeader("x-powered-by", "next.js") {
		techSet["Next.js"] = struct{}{}
	}
	if hasGlobal("__NUXT__", "$nuxt") || strings.Contains(lowerDOM, "/_nuxt/") {
		techSet["Nuxt.js"] = struct{}{}
	}
	if hasGlobal("React", "__REACT_DEVTOOLS_GLOBAL_HOOK__") || strings.Contains(lowerDOM, "data-reactroot") || hasURL("react.production") {
		techSet["React"] = struct{}{}
	}
	if hasGlobal("Vue", "__VUE__") || strings.Contains(lowerDOM, "data-v-") || hasURL("vue.min.js") || hasURL("vue.global") {
		techSet["Vue.js"] = struct{}{}
	}
	if hasGlobal("ng", "angular") || strings.Contains(lowerDOM, "ng-version") {
		techSet["Angular"] = struct{}{}
	}
	if hasGlobal("jQuery", "$") && (hasURL("jquery") || strings.Contains(lowerDOM, "jquery")) {
		techSet["jQuery"] = struct{}{}
	}
	if hasGlobal("bootstrap") || strings.Contains(lowerDOM, "bootstrap") || hasURL("bootstrap") {
		techSet["Bootstrap"] = struct{}{}
	}
	if strings.Contains(lowerDOM, "tailwindcss") || hasURL("tailwindcss") {
		techSet["Tailwind CSS"] = struct{}{}
	}

	// CMS & Ecommerce
	if strings.Contains(lowerDOM, "wp-content/") || strings.Contains(lowerDOM, "wp-includes/") || hasGlobal("wp") {
		techSet["WordPress"] = struct{}{}
	}
	if hasGlobal("Shopify") || strings.Contains(lowerDOM, "cdn.shopify.com") {
		techSet["Shopify"] = struct{}{}
	}

	// Analytics & Trackers
	if hasGlobal("gtag", "ga", "dataLayer") || hasURL("googletagmanager.com") || hasURL("google-analytics.com") {
		techSet["Google Analytics"] = struct{}{}
	}
	if hasGlobal("fbq") || hasURL("connect.facebook.net") || hasURL("fbevents.js") {
		techSet["Facebook Pixel"] = struct{}{}
	}

	return sortedKeys(techSet)
}
