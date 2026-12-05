package scanner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

// VerdictCollector implements Engine 5 (The Verdict Engine):
// Heuristic phishing/gambling/credential-exfil scoring plus optional VirusTotal lookup.
type VerdictCollector struct {
	VTAPIKey string
	Offline  bool
}

func (VerdictCollector) Name() string { return "verdict" }

func (VerdictCollector) Setup(_ context.Context, _ *rod.Page) error { return nil }

func (vc VerdictCollector) Collect(ctx context.Context, _ *rod.Page, report *models.ForensicReport, _ string) error {
	var domHTML string
	if report.Artifacts.DOM != "" {
		if b, err := os.ReadFile(report.Artifacts.DOM); err == nil {
			domHTML = string(b)
		}
	}

	verdict := evaluateVerdict(report, domHTML)

	if !vc.Offline && vc.VTAPIKey != "" {
		if detected := queryVirusTotalURL(ctx, vc.VTAPIKey, report.Task.FinalURL); detected > 0 {
			verdict.VTDetected = detected
			verdict.Score = min(100, verdict.Score+min(60, detected*10))
			verdict.Categories = appendUnique(verdict.Categories, "ThreatIntel")
			verdict.Reasons = append(verdict.Reasons, fmt.Sprintf("VirusTotal flagged by %d engine(s)", detected))
		}
	}

	switch {
	case verdict.Score >= 60:
		verdict.Level = "malicious"
		verdict.Malicious = true
	case verdict.Score >= 25:
		verdict.Level = "suspicious"
	default:
		verdict.Level = "clean"
	}

	report.Verdicts = verdict
	return nil
}

func evaluateVerdict(report *models.ForensicReport, domHTML string) *models.VerdictsInfo {
	v := &models.VerdictsInfo{
		Level: "clean",
	}

	lowerTitle := strings.ToLower(report.Page.Title)
	lowerDOM := strings.ToLower(domHTML)
	domain := strings.ToLower(report.Page.Domain)

	hasPasswordInput := strings.Contains(lowerDOM, `type="password"`) || strings.Contains(lowerDOM, `type='password'`)

	// 1. Brand impersonation heuristic
	type brandRule struct {
		keyword  string
		official []string
		label    string
	}
	brands := []brandRule{
		{keyword: "microsoft", official: []string{"microsoft.com", "live.com", "office.com", "microsoftonline.com"}, label: "Microsoft"},
		{keyword: "paypal", official: []string{"paypal.com"}, label: "PayPal"},
		{keyword: "apple id", official: []string{"apple.com", "icloud.com"}, label: "Apple"},
		{keyword: "binance", official: []string{"binance.com"}, label: "Binance"},
		{keyword: "coinbase", official: []string{"coinbase.com"}, label: "Coinbase"},
	}
	for _, b := range brands {
		if (strings.Contains(lowerTitle, b.keyword) || strings.Contains(lowerDOM, b.keyword)) &&
			!matchesOfficialDomain(domain, b.official) && hasPasswordInput {
			v.Score += 45
			v.Categories = appendUnique(v.Categories, "Phishing")
			v.Reasons = append(v.Reasons, fmt.Sprintf("Potential %s brand impersonation with password form on %s", b.label, domain))
			break
		}
	}

	// 2. Gambling / illegal promotion keywords
	gamblingKeywords := []string{"slot gacor", "maxwin", "judi online", "togel online", "deposit pulsa", "casino bonus"}
	var gamblingHits int
	for _, kw := range gamblingKeywords {
		if strings.Contains(lowerTitle, kw) || strings.Contains(lowerDOM, kw) {
			gamblingHits++
		}
	}
	if gamblingHits > 0 {
		v.Score += min(50, gamblingHits*25)
		v.Categories = appendUnique(v.Categories, "Gambling")
		v.Reasons = append(v.Reasons, fmt.Sprintf("Matched %d gambling keyword indicator(s)", gamblingHits))
	}

	// 3. Forms posting to external domains or IP literals
	if report.Data != nil {
		for _, f := range report.Data.Forms {
			parsed, err := url.Parse(f.Action)
			if err != nil || parsed.Hostname() == "" {
				continue
			}
			host := strings.ToLower(parsed.Hostname())
			if net.ParseIP(host) != nil {
				v.Score += 30
				v.Categories = appendUnique(v.Categories, "Phishing")
				v.Reasons = append(v.Reasons, fmt.Sprintf("Form posts directly to IP literal %s", host))
				break
			}
			if domain != "" && !strings.EqualFold(host, domain) && !strings.HasSuffix(host, "."+domain) {
				v.Score += 20
				v.Reasons = append(v.Reasons, fmt.Sprintf("Form posts to external domain %s", host))
				break
			}
		}

		// 4. Unverified TLS certificate
		if report.Data.TLS != nil && !report.Data.TLS.Verified {
			v.Score += 20
			v.Categories = appendUnique(v.Categories, "InsecureTLS")
			v.Reasons = append(v.Reasons, "HTTPS certificate failed chain/hostname verification")
		}
	}

	if v.Score > 100 {
		v.Score = 100
	}
	return v
}

func matchesOfficialDomain(domain string, officials []string) bool {
	for _, off := range officials {
		if domain == off || strings.HasSuffix(domain, "."+off) {
			return true
		}
	}
	return false
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func queryVirusTotalURL(ctx context.Context, apiKey, rawURL string) int {
	if rawURL == "" {
		return 0
	}
	urlID := base64.RawURLEncoding.EncodeToString([]byte(rawURL))
	endpoint := "https://www.virustotal.com/api/v3/urls/" + urlID

	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("x-apikey", apiKey)

	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return 0
	}

	var payload struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious int `json:"malicious"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return 0
	}
	return payload.Data.Attributes.LastAnalysisStats.Malicious
}

