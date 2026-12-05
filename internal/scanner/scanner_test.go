package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryhnmhrdka/fennec/internal/models"
)

func TestNormalizeURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "bare domain", input: "example.com", want: "https://example.com"},
		{name: "domain with path", input: "orbit4dmax.com/login", want: "https://orbit4dmax.com/login"},
		{name: "http preserved", input: "http://127.0.0.1:8080/test", want: "http://127.0.0.1:8080/test"},
		{name: "whitespace trimmed", input: "  https://example.com  ", want: "https://example.com"},
		{name: "empty rejected", input: "   ", wantErr: true},
		{name: "javascript scheme rejected", input: "javascript:alert(1)", wantErr: true},
		{name: "file scheme rejected", input: "file:///etc/passwd", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeURL(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>Fennec Test Page</title></head>
<body>
  <h1 id="status">Initial</h1>
  <script>
    document.getElementById("status").textContent = "RenderedByJS";
  </script>
</body>
</html>`))
	}))
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "scan_out")
	var stages []string

	report, err := Run(context.Background(), Config{
		TargetURL: srv.URL,
		OutputDir: outDir,
		Timeout:   30 * time.Second,
		OnProgress: func(stage, _ string) {
			stages = append(stages, stage)
		},
	})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}

	if report.Page.Title != "Fennec Test Page" {
		t.Errorf("unexpected title: %q", report.Page.Title)
	}
	if report.Page.DOMSizeBytes == 0 {
		t.Errorf("expected non-zero DOMSizeBytes")
	}
	if len(stages) == 0 {
		t.Errorf("expected progress callbacks to be invoked")
	}

	domBytes, err := os.ReadFile(report.Artifacts.DOM)
	if err != nil {
		t.Fatalf("read dom.html: %v", err)
	}
	if !strings.Contains(string(domBytes), "RenderedByJS") {
		t.Errorf("expected JS-mutated DOM in dom.html, got: %s", string(domBytes))
	}

	shotBytes, err := os.ReadFile(report.Artifacts.Screenshot)
	if err != nil {
		t.Fatalf("read screenshot.png: %v", err)
	}
	pngHeader := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	if !bytes.HasPrefix(shotBytes, pngHeader) {
		t.Errorf("screenshot.png does not have valid PNG header")
	}

	reportBytes, err := os.ReadFile(report.Artifacts.Report)
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	var decoded models.ForensicReport
	if err := json.Unmarshal(reportBytes, &decoded); err != nil {
		t.Fatalf("unmarshal report.json: %v", err)
	}
	if decoded.Task.URL != srv.URL {
		t.Errorf("decoded report URL = %q, want %q", decoded.Task.URL, srv.URL)
	}
	if decoded.Stats == nil || decoded.Stats.Requests < 1 {
		t.Fatalf("expected network stats to record >= 1 request, got %+v", decoded.Stats)
	}
	if decoded.Artifacts.HAR == "" {
		t.Fatalf("expected har.json path in artifacts")
	}
}

func TestNetworkCaptureRedirectAndHAR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Redirected</title></head><body><script src="/app.js"></script></body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`window.fennecLoaded = true;`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "redirect_scan")
	report, err := Run(context.Background(), Config{
		TargetURL: srv.URL + "/start",
		OutputDir: outDir,
		Timeout:   30 * time.Second,
	})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}

	if report.Page.Status != http.StatusOK {
		t.Errorf("expected final page status 200, got %d", report.Page.Status)
	}
	if report.Stats == nil || report.Stats.Requests < 2 {
		t.Fatalf("expected >= 2 requests (document + app.js), got %+v", report.Stats)
	}
	if report.Data == nil || len(report.Data.Requests) < 2 {
		t.Fatalf("expected >= 2 recorded transactions in report.Data.Requests")
	}

	var foundRedirect bool
	for _, tx := range report.Data.Requests {
		if len(tx.RedirectChain) > 0 && tx.RedirectChain[0].Status == http.StatusFound {
			foundRedirect = true
		}
	}
	if !foundRedirect {
		t.Errorf("expected redirect chain with 302 hop to be recorded")
	}

	harBytes, err := os.ReadFile(report.Artifacts.HAR)
	if err != nil {
		t.Fatalf("read har.json: %v", err)
	}
	var har models.HARLog
	if err := json.Unmarshal(harBytes, &har); err != nil {
		t.Fatalf("unmarshal har.json: %v", err)
	}
	if har.Log.Version != "1.2" {
		t.Errorf("expected HAR version 1.2, got %q", har.Log.Version)
	}
	if len(har.Log.Entries) < 2 {
		t.Errorf("expected >= 2 HAR entries, got %d", len(har.Log.Entries))
	}
}

func TestGradeSecurityHeadersAndPublicIP(t *testing.T) {
	full := gradeSecurityHeaders(map[string]string{
		"Strict-Transport-Security": "max-age=31536000",
		"Content-Security-Policy":   "default-src 'self'",
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Permissions-Policy":        "geolocation=()",
	})
	if full.Grade != "A+" || full.Score != 100 || len(full.Missing) != 0 {
		t.Errorf("expected A+ (100), got %+v", full)
	}

	empty := gradeSecurityHeaders(map[string]string{"Server": "nginx"})
	if empty.Grade != "F" || empty.Score != 0 || len(empty.Missing) != 6 {
		t.Errorf("expected F (0, 6 missing), got %+v", empty)
	}

	if isPublicIP("127.0.0.1") || isPublicIP("10.0.0.1") || isPublicIP("192.168.1.1") || isPublicIP("::1") {
		t.Errorf("private/loopback IPs should not be classified as public")
	}
	if !isPublicIP("1.1.1.1") || !isPublicIP("2606:4700:4700::1111") {
		t.Errorf("public IPs should be classified as public")
	}
}

func TestSecurityHeadersCookiesAndTLS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.SetCookie(w, &http.Cookie{
			Name:     "fennec_sid",
			Value:    "xyz123",
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>SecTest</title></head><body>OK</body></html>`))
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		TargetURL: srv.URL,
		OutputDir: filepath.Join(t.TempDir(), "sec_scan"),
		Timeout:   30 * time.Second,
		Offline:   true,
	})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}

	if report.Data == nil || report.Data.SecurityHeaders == nil {
		t.Fatalf("expected security headers analysis")
	}
	if report.Data.SecurityHeaders.Score != 75 || report.Data.SecurityHeaders.Grade != "B" {
		t.Errorf("expected score 75 / grade B, got %+v", report.Data.SecurityHeaders)
	}
	if len(report.Data.Cookies) == 0 || report.Data.Cookies[0].Name != "fennec_sid" || !report.Data.Cookies[0].HTTPOnly {
		t.Errorf("expected fennec_sid HttpOnly cookie, got %+v", report.Data.Cookies)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer tlsSrv.Close()

	parsed, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse tlsSrv URL: %v", err)
	}
	tlsInfo := inspectTLS(context.Background(), parsed.Hostname(), parsed.Port())
	if tlsInfo == nil {
		t.Fatalf("expected non-nil TLSCertInfo from httptest TLS server")
	}
	if tlsInfo.SHA256Fingerprint == "" || tlsInfo.Protocol == "" {
		t.Errorf("expected fingerprint and protocol, got %+v", tlsInfo)
	}
	if tlsInfo.Verified {
		t.Errorf("expected self-signed test cert to have Verified=false")
	}
}

func TestProfilerGlobalsConsoleLinksAndTech(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "Next.js")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>Profiler Test</title></head>
<body>
  <a href="https://external.example.org/docs">External</a>
  <form action="/login" method="post"><input name="u"></form>
  <script>
    window.api_endpoint = "https://staging.example.com/v1";
    window.__NEXT_DATA__ = { page: "/" };
    console.log("fennec-probe-log");
    console.warn("fennec-warn");
  </script>
</body>
</html>`))
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		TargetURL: srv.URL,
		OutputDir: filepath.Join(t.TempDir(), "profiler_scan"),
		Timeout:   30 * time.Second,
		Offline:   true,
	})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}

	var foundGlobal bool
	for _, g := range report.Data.Globals {
		if g.Name == "api_endpoint" && strings.Contains(g.Value, "staging.example.com") {
			foundGlobal = true
		}
	}
	if !foundGlobal {
		t.Errorf("expected custom global api_endpoint, got %+v", report.Data.Globals)
	}

	var foundLog bool
	for _, c := range report.Data.Console {
		if c.Type == "log" && strings.Contains(c.Text, "fennec-probe-log") {
			foundLog = true
		}
	}
	if !foundLog {
		t.Errorf("expected console.log entry, got %+v", report.Data.Console)
	}

	if len(report.Lists.Links) == 0 || report.Lists.Links[0] != "https://external.example.org/docs" {
		t.Errorf("expected outbound link, got %+v", report.Lists.Links)
	}
	if len(report.Data.Forms) != 1 || report.Data.Forms[0].Method != "POST" {
		t.Errorf("expected POST form, got %+v", report.Data.Forms)
	}

	techMap := make(map[string]bool)
	for _, tech := range report.Lists.Technologies {
		techMap[tech] = true
	}
	if !techMap["Next.js"] || !techMap["nginx"] {
		t.Errorf("expected Next.js and nginx in technologies, got %+v", report.Lists.Technologies)
	}
}

func TestVerdictHTMLAndBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/phish" {
			_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>Microsoft Account Sign In</title></head>
<body>
  <form action="https://evil.example.net/steal" method="post">
    <input type="password" name="pw">
  </form>
</body>
</html>`))
			return
		}
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Clean Site</title></head><body>Hello</body></html>`))
	}))
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "batch_out")
	results := RunBatch(context.Background(), []string{
		srv.URL + "/phish",
		srv.URL + "/clean",
	}, Config{
		OutputDir: outDir,
		Timeout:   30 * time.Second,
		Offline:   true,
	}, 2, nil)

	if len(results) != 2 {
		t.Fatalf("expected 2 batch results, got %d", len(results))
	}
	for _, res := range results {
		if res.Error != "" {
			t.Fatalf("batch item %s failed: %s", res.URL, res.Error)
		}
	}

	phishRep := results[0].Report
	if phishRep.Verdicts == nil || !phishRep.Verdicts.Malicious || phishRep.Verdicts.Level != "malicious" {
		t.Errorf("expected malicious phishing verdict, got %+v", phishRep.Verdicts)
	}
	if phishRep.Artifacts.HTML == "" {
		t.Fatalf("expected report.html path in artifacts")
	}
	htmlBytes, err := os.ReadFile(phishRep.Artifacts.HTML)
	if err != nil {
		t.Fatalf("read report.html: %v", err)
	}
	if !strings.Contains(string(htmlBytes), "Fennec Forensic Report") {
		t.Errorf("unexpected report.html contents")
	}

	cleanRep := results[1].Report
	if cleanRep.Verdicts == nil || cleanRep.Verdicts.Level != "clean" {
		t.Errorf("expected clean verdict, got %+v", cleanRep.Verdicts)
	}
}

func TestDomainIntelParsingAndSubdomains(t *testing.T) {
	if got := extractApexDomain("app.staging.example.com"); got != "example.com" {
		t.Errorf("extractApexDomain = %q, want example.com", got)
	}
	if got := extractApexDomain("portal.company.co.uk"); got != "company.co.uk" {
		t.Errorf("extractApexDomain ccTLD = %q, want company.co.uk", got)
	}

	rdapJSON := `{
		"status": ["client transfer prohibited"],
		"events": [
			{"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"},
			{"eventAction": "expiration", "eventDate": "2030-01-15T00:00:00Z"}
		],
		"nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
		"entities": [{
			"roles": ["registrar"],
			"vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare Registrar"]]]
		}]
	}`
	rdap := parseRDAPResponse([]byte(rdapJSON))
	if rdap == nil || rdap.Registrar != "Cloudflare Registrar" || rdap.AgeDays <= 0 {
		t.Fatalf("unexpected RDAP parse: %+v", rdap)
	}
	if len(rdap.NameServers) != 1 || rdap.NameServers[0] != "ns1.example.com" {
		t.Errorf("unexpected RDAP nameservers: %+v", rdap.NameServers)
	}

	whoisRaw := "Registrar: NameCheap, Inc.\nCreation Date: 2019-05-01T12:00:00Z\nRegistry Expiry Date: 2029-05-01T12:00:00Z\nName Server: dns1.registrar-servers.com\n"
	wh := parseWHOISText(whoisRaw)
	if wh.Registrar != "NameCheap, Inc." || wh.AgeDays <= 0 || len(wh.NameServers) != 1 {
		t.Errorf("unexpected WHOIS parse: %+v", wh)
	}

	di := collectDomainIntel(
		context.Background(),
		"app.example.com",
		[]string{"app.example.com", "api.example.com", "cdn.other.org"},
		[]models.DNSRecordSet{{Domain: "example.com", NS: []string{"ns1.example.com"}}},
		true,
	)
	if di == nil || di.ApexDomain != "example.com" {
		t.Fatalf("unexpected DomainInfo: %+v", di)
	}
	if len(di.Subdomains) != 2 || di.Subdomains[0] != "api.example.com" || di.Subdomains[1] != "app.example.com" {
		t.Errorf("unexpected subdomains: %+v", di.Subdomains)
	}
	if len(di.NameServers) != 1 || di.NameServers[0] != "ns1.example.com" {
		t.Errorf("unexpected nameservers: %+v", di.NameServers)
	}

	ht := parseHackerTarget("api.example.com,1.2.3.4\nwww.example.com,5.6.7.8\n")
	if len(ht) != 2 || ht[0] != "api.example.com" {
		t.Errorf("unexpected parseHackerTarget: %+v", ht)
	}
	cs := parseCertSpotter([]byte(`[{"dns_names":["*.example.com","mail.example.com"]}]`))
	if len(cs) != 2 || normalizeSubdomain(cs[0], "example.com") != "" || normalizeSubdomain(cs[1], "example.com") != "mail.example.com" {
		t.Errorf("unexpected parseCertSpotter/normalizeSubdomain: %+v", cs)
	}

	view := buildHTMLReportView(&models.ForensicReport{
		Page: models.PageInfo{Domain: "app.example.com"},
		Lists: &models.ListsInfo{
			Domains: []string{"app.example.com", "cdn.thirdparty.net"},
		},
		Data: &models.DataInfo{
			DomainInfo: &models.DomainInfo{
				ApexDomain: "example.com",
				Subdomains: []string{"api.example.com", "app.example.com"},
			},
			DNS: []models.DNSRecordSet{
				{Domain: "cdn.thirdparty.net", A: []string{"9.9.9.9"}},
				{Domain: "example.com", A: []string{"1.1.1.1"}},
				{Domain: "app.example.com", A: []string{"2.2.2.2"}},
			},
		},
	})
	if len(view.TargetDNS) != 2 || len(view.ExternalDNS) != 1 {
		t.Fatalf("expected 2 target DNS and 1 external DNS, got %d / %d", len(view.TargetDNS), len(view.ExternalDNS))
	}
	if len(view.Subdomains) != 2 || view.Subdomains[0].Observed || !view.Subdomains[1].Observed {
		t.Errorf("expected passive api.example.com and active app.example.com, got %+v", view.Subdomains)
	}
}

