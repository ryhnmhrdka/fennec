package scanner

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/ryhnmhrdka/fennec/internal/models"
)

// BatchResult holds the outcome of a single URL in a concurrent batch scan.
type BatchResult struct {
	Index  int                    `json:"index"`
	URL    string                 `json:"url"`
	Report *models.ForensicReport `json:"report,omitempty"`
	Error  string                 `json:"error,omitempty"`
}

// RunBatch scans multiple URLs concurrently using a bounded worker pool.
func RunBatch(ctx context.Context, urls []string, baseCfg Config, concurrency int, onResult func(BatchResult)) []BatchResult {
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > len(urls) && len(urls) > 0 {
		concurrency = len(urls)
	}

	results := make([]BatchResult, len(urls))
	type job struct {
		idx int
		url string
	}

	jobs := make(chan job, len(urls))
	for i, u := range urls {
		jobs <- job{idx: i, url: u}
	}
	close(jobs)

	var wg sync.WaitGroup
	var cbMu sync.Mutex

	baseDir := baseCfg.OutputDir
	if baseDir == "" {
		baseDir = filepath.Join("reports", fmt.Sprintf("batch_%d", time.Now().Unix()))
	}

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				cfg := baseCfg
				cfg.TargetURL = j.url
				cfg.OutputDir = filepath.Join(baseDir, fmt.Sprintf("item_%03d", j.idx+1))
				cfg.OnProgress = nil

				rep, err := Run(ctx, cfg)
				res := BatchResult{
					Index:  j.idx,
					URL:    j.url,
					Report: rep,
				}
				if err != nil {
					res.Error = err.Error()
				}
				results[j.idx] = res

				if onResult != nil {
					cbMu.Lock()
					onResult(res)
					cbMu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
	return results
}

