package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryhnmhrdka/fennec/internal/models"
)

func TestServerEndpoints(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>API Scan</title></head><body>Hi</body></html>`))
	}))
	defer target.Close()

	reportsDir := filepath.Join(t.TempDir(), "reports")
	api := httptest.NewServer(NewHandler(reportsDir))
	defer api.Close()

	// 1. /healthz
	resp, err := http.Get(api.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d", resp.StatusCode)
	}

	// 2. POST /api/v1/scan
	body, _ := json.Marshal(ScanRequest{
		URL:            target.URL,
		TimeoutSeconds: 30,
		Offline:        true,
	})
	scanResp, err := http.Post(api.URL+"/api/v1/scan", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/v1/scan: %v", err)
	}
	defer func() { _ = scanResp.Body.Close() }()
	if scanResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/scan, got %d", scanResp.StatusCode)
	}

	var rep models.ForensicReport
	if err := json.NewDecoder(scanResp.Body).Decode(&rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep.Page.Title != "API Scan" {
		t.Errorf("unexpected title: %q", rep.Page.Title)
	}

	// 3. GET /reports/<scan>/report.html
	relHTML := strings.TrimPrefix(rep.Artifacts.HTML, reportsDir)
	htmlResp, err := http.Get(api.URL + "/reports" + relHTML)
	if err != nil {
		t.Fatalf("GET /reports: %v", err)
	}
	_ = htmlResp.Body.Close()
	if htmlResp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 from report.html, got %d", htmlResp.StatusCode)
	}
}

