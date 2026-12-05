package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ryhnmhrdka/fennec/internal/scanner"
)

// ScanRequest is the JSON payload accepted by POST /api/v1/scan.
type ScanRequest struct {
	URL            string `json:"url"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	Proxy          string `json:"proxy,omitempty"`
	Offline        bool   `json:"offline,omitempty"`
	VTAPIKey       string `json:"vt_api_key,omitempty"`
}

// NewHandler builds the HTTP router for Fennec's API server and report viewer.
func NewHandler(reportsDir string) http.Handler {
	if reportsDir == "" {
		reportsDir = "reports"
	}
	_ = os.MkdirAll(reportsDir, 0o755)

	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "fennec",
		})
	})

	mux.HandleFunc("POST /api/v1/scan", func(w http.ResponseWriter, r *http.Request) {
		var req ScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.URL == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url is required"})
			return
		}

		timeout := 30 * time.Second
		if req.TimeoutSeconds > 0 {
			timeout = time.Duration(req.TimeoutSeconds) * time.Second
		}

		outDir := filepath.Join(reportsDir, fmt.Sprintf("scan_%d", time.Now().UnixNano()))
		report, err := scanner.Run(r.Context(), scanner.Config{
			TargetURL: req.URL,
			OutputDir: outDir,
			Timeout:   timeout,
			Proxy:     req.Proxy,
			Offline:   req.Offline,
			VTAPIKey:  req.VTAPIKey,
		})
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, report)
	})

	mux.Handle("GET /reports/", http.StripPrefix("/reports/", http.FileServer(http.Dir(reportsDir))))

	return mux
}

// Serve starts Fennec's HTTP API server and blocks until ctx is cancelled.
func Serve(ctx context.Context, addr, reportsDir string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           NewHandler(reportsDir),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

