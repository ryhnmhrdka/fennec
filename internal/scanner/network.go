package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

type trackedRequest struct {
	tx             models.NetworkTransaction
	reqMonotonic   float64
	respMonotonic  float64
	endMonotonic   float64
	rawTiming      *proto.NetworkResourceTiming
	headersEncoded int64
}

// NetworkCollector intercepts CDP network events, records timing/redirect telemetry,
// populates report.Stats/Data/Lists, and exports a standard HAR 1.2 archive.
type NetworkCollector struct {
	mu           sync.Mutex
	order        []string
	requests     map[string]*trackedRequest
	listenCancel context.CancelFunc
	listenDone   chan struct{}
}

// NewNetworkCollector creates an initialized NetworkCollector.
func NewNetworkCollector() *NetworkCollector {
	return &NetworkCollector{
		requests: make(map[string]*trackedRequest),
	}
}

func (n *NetworkCollector) Name() string { return "network" }

// Setup enables CDP Network domain events and starts capturing transactions.
func (n *NetworkCollector) Setup(ctx context.Context, page *rod.Page) error {
	if err := (proto.NetworkEnable{}).Call(page.Context(ctx)); err != nil {
		return fmt.Errorf("enable CDP network: %w", err)
	}

	listenCtx, cancel := context.WithCancel(ctx)
	n.listenCancel = cancel
	n.listenDone = make(chan struct{})

	wait := page.Context(listenCtx).EachEvent(
		func(e *proto.NetworkRequestWillBeSent) {
			n.onRequestWillBeSent(e)
		},
		func(e *proto.NetworkResponseReceived) {
			n.onResponseReceived(e)
		},
		func(e *proto.NetworkDataReceived) {
			n.onDataReceived(e)
		},
		func(e *proto.NetworkLoadingFinished) {
			n.onLoadingFinished(e)
		},
		func(e *proto.NetworkLoadingFailed) {
			n.onLoadingFailed(e)
		},
	)

	go func() {
		defer close(n.listenDone)
		wait()
	}()

	return nil
}

func (n *NetworkCollector) onRequestWillBeSent(e *proto.NetworkRequestWillBeSent) {
	n.mu.Lock()
	defer n.mu.Unlock()

	id := string(e.RequestID)
	tr, exists := n.requests[id]
	if !exists {
		tr = &trackedRequest{
			tx: models.NetworkTransaction{
				RequestID:    id,
				Method:       e.Request.Method,
				URL:          e.Request.URL,
				ResourceType: string(e.Type),
				StartedAt:    e.WallTime.Time().UTC(),
			},
			reqMonotonic: float64(e.Timestamp),
		}
		n.requests[id] = tr
		n.order = append(n.order, id)
	}

	if e.RedirectResponse != nil {
		respHeaders := headersToMap(e.RedirectResponse.Headers)
		loc := respHeaders["location"]
		if loc == "" {
			loc = respHeaders["Location"]
		}
		tr.tx.RedirectChain = append(tr.tx.RedirectChain, models.RedirectHop{
			URL:      e.RedirectResponse.URL,
			Status:   e.RedirectResponse.Status,
			Location: loc,
		})
		tr.tx.URL = e.Request.URL
		tr.tx.Method = e.Request.Method
	}

	if len(e.Request.Headers) > 0 {
		tr.tx.RequestHeaders = headersToMap(e.Request.Headers)
	}
}

func (n *NetworkCollector) onResponseReceived(e *proto.NetworkResponseReceived) {
	n.mu.Lock()
	defer n.mu.Unlock()

	id := string(e.RequestID)
	tr, exists := n.requests[id]
	if !exists {
		tr = &trackedRequest{
			tx: models.NetworkTransaction{
				RequestID:    id,
				URL:          e.Response.URL,
				ResourceType: string(e.Type),
				StartedAt:    time.Now().UTC(),
			},
		}
		n.requests[id] = tr
		n.order = append(n.order, id)
	}

	tr.respMonotonic = float64(e.Timestamp)
	tr.rawTiming = e.Response.Timing
	tr.tx.URL = e.Response.URL
	tr.tx.Status = e.Response.Status
	tr.tx.StatusText = e.Response.StatusText
	tr.tx.Protocol = e.Response.Protocol
	tr.tx.MIMEType = e.Response.MIMEType
	tr.tx.RemoteIP = e.Response.RemoteIPAddress
	if e.Response.RemotePort != nil {
		tr.tx.RemotePort = *e.Response.RemotePort
	}
	tr.tx.FromCache = e.Response.FromDiskCache || e.Response.FromServiceWorker
	tr.headersEncoded = int64(e.Response.EncodedDataLength)
	if len(e.Response.Headers) > 0 {
		tr.tx.ResponseHeaders = headersToMap(e.Response.Headers)
	}
	if tr.tx.ResourceType == "" {
		tr.tx.ResourceType = string(e.Type)
	}
}

func (n *NetworkCollector) onDataReceived(e *proto.NetworkDataReceived) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if tr, exists := n.requests[string(e.RequestID)]; exists {
		tr.tx.UncompressedBytes += int64(e.DataLength)
	}
}

func (n *NetworkCollector) onLoadingFinished(e *proto.NetworkLoadingFinished) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if tr, exists := n.requests[string(e.RequestID)]; exists {
		tr.endMonotonic = float64(e.Timestamp)
		tr.tx.TransferBytes = int64(e.EncodedDataLength)
	}
}

func (n *NetworkCollector) onLoadingFailed(e *proto.NetworkLoadingFailed) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if tr, exists := n.requests[string(e.RequestID)]; exists {
		tr.endMonotonic = float64(e.Timestamp)
		tr.tx.Failed = true
		tr.tx.ErrorText = e.ErrorText
	}
}

// Collect finalizes network event capture, enriches the report, and writes har.json.
func (n *NetworkCollector) Collect(_ context.Context, _ *rod.Page, report *models.ForensicReport, artifactDir string) error {
	if n.listenCancel != nil {
		n.listenCancel()
	}
	if n.listenDone != nil {
		<-n.listenDone
	}

	n.mu.Lock()
	txs := make([]models.NetworkTransaction, 0, len(n.order))
	domainSet := make(map[string]struct{})
	ipSet := make(map[string]struct{})
	var httpsCount, ipv6Count int

	for _, id := range n.order {
		tr := n.requests[id]
		tr.tx.Timing = computeTiming(tr)
		if tr.tx.TransferBytes == 0 && tr.headersEncoded > 0 {
			tr.tx.TransferBytes = tr.headersEncoded
		}

		if strings.HasPrefix(strings.ToLower(tr.tx.URL), "https://") {
			httpsCount++
		}
		if parsed, err := url.Parse(tr.tx.URL); err == nil && parsed.Hostname() != "" {
			domainSet[parsed.Hostname()] = struct{}{}
		}
		if tr.tx.RemoteIP != "" {
			ipSet[tr.tx.RemoteIP] = struct{}{}
			if ip := net.ParseIP(tr.tx.RemoteIP); ip != nil && ip.To4() == nil {
				ipv6Count++
			}
		}

		if report.Page.Status == 0 && strings.EqualFold(tr.tx.ResourceType, "Document") && tr.tx.Status > 0 {
			report.Page.Status = tr.tx.Status
			report.Page.MIMEType = tr.tx.MIMEType
		}

		txs = append(txs, tr.tx)
	}
	n.mu.Unlock()

	domains := sortedKeys(domainSet)
	ips := sortedKeys(ipSet)

	var httpsPct, ipv6Pct float64
	if len(txs) > 0 {
		httpsPct = float64(httpsCount) * 100.0 / float64(len(txs))
		ipv6Pct = float64(ipv6Count) * 100.0 / float64(len(txs))
	}

	if report.Stats == nil {
		report.Stats = &models.StatsInfo{}
	}
	report.Stats.Requests = len(txs)
	report.Stats.HTTPSPercent = httpsPct
	report.Stats.IPv6Percent = ipv6Pct
	report.Stats.Domains = len(domains)
	report.Stats.IPs = len(ips)

	if report.Data == nil {
		report.Data = &models.DataInfo{}
	}
	report.Data.Requests = txs

	if report.Lists == nil {
		report.Lists = &models.ListsInfo{}
	}
	report.Lists.Domains = domains
	report.Lists.IPs = ips

	harPath := filepath.Join(artifactDir, "har.json")
	harDoc := buildHAR(report, txs)
	encoded, err := json.MarshalIndent(harDoc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal har.json: %w", err)
	}
	if err := os.WriteFile(harPath, append(encoded, '\n'), 0o644); err != nil {
		return fmt.Errorf("write har.json: %w", err)
	}
	report.Artifacts.HAR = harPath

	return nil
}

func computeTiming(tr *trackedRequest) *models.NetworkTiming {
	t := &models.NetworkTiming{}
	if rt := tr.rawTiming; rt != nil {
		if rt.DNSStart >= 0 && rt.DNSEnd >= rt.DNSStart {
			t.DNSMs = rt.DNSEnd - rt.DNSStart
		}
		if rt.ConnectStart >= 0 && rt.ConnectEnd >= rt.ConnectStart {
			t.ConnectMs = rt.ConnectEnd - rt.ConnectStart
		}
		if rt.SslStart >= 0 && rt.SslEnd >= rt.SslStart {
			t.TLSMs = rt.SslEnd - rt.SslStart
		}
		if rt.SendEnd >= 0 && rt.ReceiveHeadersEnd >= rt.SendEnd {
			t.TTFBMs = rt.ReceiveHeadersEnd - rt.SendEnd
		}
	}
	if tr.endMonotonic > 0 && tr.respMonotonic > 0 && tr.endMonotonic >= tr.respMonotonic {
		t.ReceiveMs = (tr.endMonotonic - tr.respMonotonic) * 1000.0
	}
	if tr.endMonotonic > 0 && tr.reqMonotonic > 0 && tr.endMonotonic >= tr.reqMonotonic {
		t.TotalMs = (tr.endMonotonic - tr.reqMonotonic) * 1000.0
	} else {
		t.TotalMs = t.DNSMs + t.ConnectMs + t.TTFBMs + t.ReceiveMs
	}
	return t
}

func buildHAR(report *models.ForensicReport, txs []models.NetworkTransaction) models.HARLog {
	pageID := "page_1"
	entries := make([]models.HAREntry, 0, len(txs))

	for _, tx := range txs {
		var totalMs float64
		harTimings := models.HARTimings{DNS: -1, Connect: -1, SSL: -1, Send: 0, Wait: 0, Receive: 0}
		if tx.Timing != nil {
			totalMs = tx.Timing.TotalMs
			if tx.Timing.DNSMs > 0 {
				harTimings.DNS = tx.Timing.DNSMs
			}
			if tx.Timing.ConnectMs > 0 {
				harTimings.Connect = tx.Timing.ConnectMs
			}
			if tx.Timing.TLSMs > 0 {
				harTimings.SSL = tx.Timing.TLSMs
			}
			harTimings.Wait = tx.Timing.TTFBMs
			harTimings.Receive = tx.Timing.ReceiveMs
		}

		protoVer := tx.Protocol
		if protoVer == "" {
			protoVer = "http/1.1"
		}

		var redirectURL string
		if len(tx.RedirectChain) > 0 {
			redirectURL = tx.RedirectChain[len(tx.RedirectChain)-1].Location
		}

		entries = append(entries, models.HAREntry{
			Pageref:         pageID,
			StartedDateTime: tx.StartedAt.Format(time.RFC3339Nano),
			Time:            totalMs,
			Request: models.HARRequest{
				Method:      tx.Method,
				URL:         tx.URL,
				HTTPVersion: protoVer,
				Headers:     mapToHARHeaders(tx.RequestHeaders),
				QueryString: queryToHARPairs(tx.URL),
				HeadersSize: -1,
				BodySize:    -1,
			},
			Response: models.HARResponse{
				Status:      tx.Status,
				StatusText:  tx.StatusText,
				HTTPVersion: protoVer,
				Headers:     mapToHARHeaders(tx.ResponseHeaders),
				Content: models.HARContent{
					Size:     tx.UncompressedBytes,
					MimeType: tx.MIMEType,
				},
				RedirectURL: redirectURL,
				HeadersSize: -1,
				BodySize:    tx.TransferBytes,
			},
			Timings:         harTimings,
			ServerIPAddress: tx.RemoteIP,
		})
	}

	return models.HARLog{
		Log: models.HAR{
			Version: "1.2",
			Creator: models.HARCreator{
				Name:    "Fennec",
				Version: "0.2.0",
			},
			Pages: []models.HARPage{
				{
					StartedDateTime: report.Task.Time.Format(time.RFC3339Nano),
					ID:              pageID,
					Title:           report.Page.Title,
					PageTimings: models.HARPageTimings{
						OnContentLoad: -1,
						OnLoad:        float64(report.Task.DurationMs),
					},
				},
			},
			Entries: entries,
		},
	}
}

func headersToMap(h proto.NetworkHeaders) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = v.Str()
	}
	return out
}

func mapToHARHeaders(m map[string]string) []models.HARHeader {
	if len(m) == 0 {
		return []models.HARHeader{}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]models.HARHeader, 0, len(keys))
	for _, k := range keys {
		out = append(out, models.HARHeader{Name: k, Value: m[k]})
	}
	return out
}

func queryToHARPairs(rawURL string) []models.HARPair {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return []models.HARPair{}
	}
	q := parsed.Query()
	if len(q) == 0 {
		return []models.HARPair{}
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]models.HARPair, 0, len(keys))
	for _, k := range keys {
		for _, v := range q[k] {
			out = append(out, models.HARPair{Name: k, Value: v})
		}
	}
	return out
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
