package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
	"github.com/ryhnmhrdka/fennec/internal/models"
	"github.com/ryhnmhrdka/fennec/internal/scanner"
	"github.com/ryhnmhrdka/fennec/internal/server"
	"github.com/spf13/cobra"
)

const version = "1.0.0"

type scanFlags struct {
	outputDir   string
	timeout     time.Duration
	proxy       string
	browserPath string
	userAgent   string
	vtKey       string
	offline     bool
	jsonOut     bool
	noColor     bool
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "fennec",
		Short: "Fennec — The Lightweight Forensic Browser",
		Long:  "A fast, single-binary forensic browser that captures rendered DOM, screenshots, and structured telemetry in an isolated headless Chromium context.",
	}

	root.AddCommand(newScanCmd())
	root.AddCommand(newBatchCmd())
	root.AddCommand(newServeCmd())
	root.AddCommand(newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the Fennec version",
		Run: func(_ *cobra.Command, _ []string) {
			fmt.Printf("fennec %s\n", version)
		},
	}
}

func newScanCmd() *cobra.Command {
	var flags scanFlags

	cmd := &cobra.Command{
		Use:   "scan <url>",
		Short: "Scan a URL in an isolated headless browser",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return runScan(args[0], flags)
		},
	}

	cmd.Flags().StringVarP(&flags.outputDir, "output", "o", "", "Custom directory to save scan artifacts")
	cmd.Flags().DurationVarP(&flags.timeout, "timeout", "t", 30*time.Second, "Maximum scan duration")
	cmd.Flags().StringVar(&flags.proxy, "proxy", "", "Proxy server URL (e.g. socks5://127.0.0.1:9050)")
	cmd.Flags().StringVar(&flags.browserPath, "browser-path", "", "Path to custom Chromium/Chrome binary")
	cmd.Flags().StringVar(&flags.userAgent, "user-agent", "", "Custom User-Agent header")
	cmd.Flags().StringVar(&flags.vtKey, "vt-key", "", "VirusTotal API key (or set FENNEC_VT_API_KEY)")
	cmd.Flags().BoolVar(&flags.offline, "offline", false, "Disable external GeoIP/ASN/VT lookups")
	cmd.Flags().BoolVar(&flags.jsonOut, "json", false, "Print raw report JSON to stdout")
	cmd.Flags().BoolVar(&flags.noColor, "no-color", false, "Disable ANSI color styling")

	return cmd
}

func runScan(rawURL string, flags scanFlags) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	normalized, err := scanner.NormalizeURL(rawURL)
	if err != nil {
		return err
	}

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if flags.jsonOut || !isTTY {
		report, err := scanner.Run(ctx, scanner.Config{
			TargetURL:   normalized,
			OutputDir:   flags.outputDir,
			Timeout:     flags.timeout,
			Proxy:       flags.proxy,
			BrowserPath: flags.browserPath,
			UserAgent:   flags.userAgent,
			VTAPIKey:    flags.vtKey,
			Offline:     flags.offline,
		})
		if err != nil {
			return err
		}
		if flags.jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		}
		printPlainSummary(report)
		return nil
	}

	return runCinematicScan(ctx, normalized, flags)
}

type progressMsg struct {
	detail string
}

type scanDoneMsg struct {
	report *models.ForensicReport
	err    error
}

type scanModel struct {
	spinner spinner.Model
	stage   string
	target  string
	done    bool
	report  *models.ForensicReport
	err     error
	noColor bool
}

func (m scanModel) Init() tea.Cmd {
	return m.spinner.Tick
}

func (m scanModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			m.done = true
			m.err = context.Canceled
			return m, tea.Quit
		}
	case progressMsg:
		m.stage = msg.detail
		return m, nil
	case scanDoneMsg:
		m.done = true
		m.report = msg.report
		m.err = msg.err
		return m, tea.Quit
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m scanModel) View() string {
	headerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("208"))
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	if m.noColor {
		headerStyle = lipgloss.NewStyle()
		mutedStyle = lipgloss.NewStyle()
	}

	header := headerStyle.Render("🦊 Fennec | github.com/ryhnmhrdka/fennec") + "\n" +
		fmt.Sprintf("Target: %s\n", m.target) +
		mutedStyle.Render("--------------------------------------------------") + "\n"

	if !m.done {
		return header + fmt.Sprintf("[%s] %s\n", m.spinner.View(), m.stage)
	}
	if m.err != nil {
		return header + fmt.Sprintf("❌ Scan failed: %v\n", m.err)
	}
	return header + renderStyledSummary(m.report, m.noColor)
}

func runCinematicScan(ctx context.Context, targetURL string, flags scanFlags) error {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	if !flags.noColor {
		sp.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("208"))
	}

	m := scanModel{
		spinner: sp,
		stage:   "Initializing scan...",
		target:  targetURL,
		noColor: flags.noColor,
	}

	prog := tea.NewProgram(m)
	go func() {
		report, err := scanner.Run(ctx, scanner.Config{
			TargetURL:   targetURL,
			OutputDir:   flags.outputDir,
			Timeout:     flags.timeout,
			Proxy:       flags.proxy,
			BrowserPath: flags.browserPath,
			UserAgent:   flags.userAgent,
			VTAPIKey:    flags.vtKey,
			Offline:     flags.offline,
			OnProgress: func(_, detail string) {
				prog.Send(progressMsg{detail: detail})
			},
		})
		prog.Send(scanDoneMsg{report: report, err: err})
	}()

	finalModel, err := prog.Run()
	if err != nil {
		return err
	}
	if sm, ok := finalModel.(scanModel); ok && sm.err != nil {
		return sm.err
	}
	return nil
}

func renderStyledSummary(r *models.ForensicReport, noColor bool) string {
	okStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	labelStyle := lipgloss.NewStyle().Bold(true)
	if noColor {
		okStyle = lipgloss.NewStyle()
		labelStyle = lipgloss.NewStyle()
	}

	elapsed := float64(r.Task.DurationMs) / 1000.0
	summaryLines := fmt.Sprintf(
		"   • Domain:   %s\n   • Title:    %s\n   • FinalURL: %s\n   • DOM Size: %d bytes\n",
		r.Page.Domain,
		r.Page.Title,
		r.Task.FinalURL,
		r.Page.DOMSizeBytes,
	)
	if r.Stats != nil {
		summaryLines = fmt.Sprintf(
			"   • Requests: %d (%.0f%% HTTPS, %.0f%% IPv6)\n   • Domains:  %d | IPs: %d | Countries: %d\n",
			r.Stats.Requests,
			r.Stats.HTTPSPercent,
			r.Stats.IPv6Percent,
			r.Stats.Domains,
			r.Stats.IPs,
			r.Stats.Countries,
		) + summaryLines
	}
	if r.Data != nil {
		if r.Data.SecurityHeaders != nil {
			summaryLines += fmt.Sprintf("   • Headers:  Grade %s (%d/100)\n", r.Data.SecurityHeaders.Grade, r.Data.SecurityHeaders.Score)
		}
		if r.Data.TLS != nil {
			summaryLines += fmt.Sprintf("   • TLS:      %s (%s)\n", r.Data.TLS.Protocol, r.Data.TLS.Issuer)
		}
		if len(r.Data.Cookies) > 0 {
			summaryLines += fmt.Sprintf("   • Cookies:  %d captured\n", len(r.Data.Cookies))
		}
		if len(r.Data.Globals) > 0 || len(r.Data.Console) > 0 {
			summaryLines += fmt.Sprintf("   • JS/Logs:  %d globals | %d console events\n", len(r.Data.Globals), len(r.Data.Console))
		}
		if di := r.Data.DomainInfo; di != nil {
			if di.Registrar != "" || di.AgeDays > 0 {
				summaryLines += fmt.Sprintf("   • WHOIS:    %s (%d days old)\n", di.Registrar, di.AgeDays)
			}
			if len(di.Subdomains) > 0 {
				summaryLines += fmt.Sprintf("   • Subdoms:  %d discovered\n", len(di.Subdomains))
			}
		}
	}
	if r.Lists != nil && len(r.Lists.Technologies) > 0 {
		summaryLines += fmt.Sprintf("   • Tech:     %s\n", strings.Join(r.Lists.Technologies, ", "))
	}
	if r.Verdicts != nil {
		verdictIcon := "✅"
		if r.Verdicts.Level == "suspicious" {
			verdictIcon = "⚠️"
		} else if r.Verdicts.Level == "malicious" {
			verdictIcon = "🚨"
		}
		cats := ""
		if len(r.Verdicts.Categories) > 0 {
			cats = " (" + strings.Join(r.Verdicts.Categories, ", ") + ")"
		}
		summaryLines += fmt.Sprintf("   • Verdict:  %s %s [%d/100]%s\n", verdictIcon, strings.ToUpper(r.Verdicts.Level), r.Verdicts.Score, cats)
	}

	artifactsTree := fmt.Sprintf(
		"   ├── %s    (Full forensic data)\n   ├── %s (Full-page render)\n   ├── %s       (Rendered DOM)\n",
		filepath.Base(r.Artifacts.Report),
		filepath.Base(r.Artifacts.Screenshot),
		filepath.Base(r.Artifacts.DOM),
	)
	if r.Artifacts.HAR != "" {
		artifactsTree += fmt.Sprintf("   ├── %s       (Standard HTTP Archive)\n", filepath.Base(r.Artifacts.HAR))
	}
	if r.Artifacts.HTML != "" {
		artifactsTree += fmt.Sprintf("   └── %s    (Local HTML report)\n", filepath.Base(r.Artifacts.HTML))
	}

	return fmt.Sprintf(
		"%s\n\n%s\n%s\n%s\n%s",
		okStyle.Render(fmt.Sprintf("✅ Scan Complete in %.2fs!", elapsed)),
		labelStyle.Render("📊 Summary:"),
		summaryLines,
		labelStyle.Render(fmt.Sprintf("📂 Artifacts saved to: %s/", r.Artifacts.Directory)),
		artifactsTree,
	)
}

func printPlainSummary(r *models.ForensicReport) {
	fmt.Print(renderStyledSummary(r, true))
}

func newBatchCmd() *cobra.Command {
	var concurrency int
	var flags scanFlags

	cmd := &cobra.Command{
		Use:   "batch <urls-file>",
		Short: "Concurrently scan a list of URLs (use '-' for stdin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			urls, err := readURLList(args[0])
			if err != nil {
				return err
			}
			if len(urls) == 0 {
				return fmt.Errorf("no URLs found in %s", args[0])
			}

			results := scanner.RunBatch(ctx, urls, scanner.Config{
				OutputDir:   flags.outputDir,
				Timeout:     flags.timeout,
				Proxy:       flags.proxy,
				BrowserPath: flags.browserPath,
				UserAgent:   flags.userAgent,
				VTAPIKey:    flags.vtKey,
				Offline:     flags.offline,
			}, concurrency, func(res scanner.BatchResult) {
				if flags.jsonOut {
					return
				}
				if res.Error != "" {
					fmt.Printf("❌ [%d] %s -> %s\n", res.Index+1, res.URL, res.Error)
				} else {
					fmt.Printf("✅ [%d] %s -> %s (%s)\n", res.Index+1, res.URL, res.Report.Verdicts.Level, res.Report.Artifacts.Directory)
				}
			})

			if flags.jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(results)
			}
			return nil
		},
	}

	cmd.Flags().IntVarP(&concurrency, "concurrency", "c", 4, "Number of concurrent browser workers")
	cmd.Flags().StringVarP(&flags.outputDir, "output", "o", "", "Base directory for batch scan artifacts")
	cmd.Flags().DurationVarP(&flags.timeout, "timeout", "t", 30*time.Second, "Per-URL scan timeout")
	cmd.Flags().StringVar(&flags.proxy, "proxy", "", "Proxy server URL")
	cmd.Flags().StringVar(&flags.browserPath, "browser-path", "", "Path to custom Chromium/Chrome binary")
	cmd.Flags().StringVar(&flags.userAgent, "user-agent", "", "Custom User-Agent header")
	cmd.Flags().StringVar(&flags.vtKey, "vt-key", "", "VirusTotal API key")
	cmd.Flags().BoolVar(&flags.offline, "offline", false, "Disable external GeoIP/ASN/VT lookups")
	cmd.Flags().BoolVar(&flags.jsonOut, "json", false, "Print batch results JSON to stdout")
	return cmd
}

func newServeCmd() *cobra.Command {
	var addr string
	var reportsDir string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start Fennec HTTP API and local report viewer server",
		RunE: func(_ *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			fmt.Printf("🦊 Fennec API & Report Viewer listening on http://%s\n", strings.TrimPrefix(addr, "http://"))
			fmt.Printf("   POST /api/v1/scan | GET /reports/ | GET /healthz\n")
			return server.Serve(ctx, addr, reportsDir)
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "Listen address")
	cmd.Flags().StringVar(&reportsDir, "reports-dir", "reports", "Directory for scan artifacts")
	return cmd
}

func readURLList(path string) ([]string, error) {
	var r *os.File
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	var urls []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	return urls, sc.Err()
}
