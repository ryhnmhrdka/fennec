package models

import "time"

// ForensicReport is the top-level urlscan.io-aligned forensic output for a single scan.
type ForensicReport struct {
	Task      TaskInfo      `json:"task"`
	Page      PageInfo      `json:"page"`
	Artifacts ArtifactInfo  `json:"artifacts"`
	Stats     *StatsInfo    `json:"stats,omitempty"`    // Phase 2+
	Data      *DataInfo     `json:"data,omitempty"`     // Phase 2-4
	Lists     *ListsInfo    `json:"lists,omitempty"`    // Phase 2-4
	Verdicts  *VerdictsInfo `json:"verdicts,omitempty"` // Phase 5
}

// TaskInfo captures metadata about the scan execution itself.
type TaskInfo struct {
	URL        string    `json:"url"`
	FinalURL   string    `json:"final_url"`
	Method     string    `json:"method"`
	Time       time.Time `json:"time"`
	DurationMs int64     `json:"duration_ms"`
	UserAgent  string    `json:"user_agent"`
}

// PageInfo captures rendered page metadata extracted from the browser context.
type PageInfo struct {
	Domain       string `json:"domain"`
	Title        string `json:"title"`
	Status       int    `json:"status,omitempty"`
	MIMEType     string `json:"mime_type,omitempty"`
	DOMSizeBytes int    `json:"dom_size_bytes"`
	Charset      string `json:"charset,omitempty"`
}

// ArtifactInfo records the output directory and generated forensic files.
type ArtifactInfo struct {
	Directory  string `json:"directory"`
	Report     string `json:"report"`
	HTML       string `json:"html,omitempty"`
	Screenshot string `json:"screenshot"`
	DOM        string `json:"dom"`
	HAR        string `json:"har,omitempty"` // Phase 2
}

// StatsInfo holds aggregate scan telemetry (populated in Phases 2-4).
type StatsInfo struct {
	Requests     int     `json:"requests,omitempty"`
	HTTPSPercent float64 `json:"https_percent,omitempty"`
	IPv6Percent  float64 `json:"ipv6_percent,omitempty"`
	Domains      int     `json:"domains,omitempty"`
	IPs          int     `json:"ips,omitempty"`
	Countries    int     `json:"countries,omitempty"`
}

// NetworkTiming captures per-request latency breakdown in milliseconds.
type NetworkTiming struct {
	DNSMs     float64 `json:"dns_ms"`
	ConnectMs float64 `json:"connect_ms"`
	TLSMs     float64 `json:"tls_ms"`
	TTFBMs    float64 `json:"ttfb_ms"`
	ReceiveMs float64 `json:"receive_ms"`
	TotalMs   float64 `json:"total_ms"`
}

// RedirectHop records a single hop in an HTTP redirect chain.
type RedirectHop struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
}

// NetworkTransaction represents a single captured HTTP/S transaction.
type NetworkTransaction struct {
	RequestID        string            `json:"request_id"`
	URL              string            `json:"url"`
	Method           string            `json:"method"`
	ResourceType     string            `json:"resource_type,omitempty"`
	Protocol         string            `json:"protocol,omitempty"`
	Status           int               `json:"status"`
	StatusText       string            `json:"status_text,omitempty"`
	MIMEType         string            `json:"mime_type,omitempty"`
	RemoteIP         string            `json:"remote_ip,omitempty"`
	RemotePort       int               `json:"remote_port,omitempty"`
	TransferBytes    int64             `json:"transfer_bytes"`
	UncompressedBytes int64            `json:"uncompressed_bytes"`
	FromCache        bool              `json:"from_cache,omitempty"`
	Failed           bool              `json:"failed,omitempty"`
	ErrorText        string            `json:"error_text,omitempty"`
	StartedAt        time.Time         `json:"started_at"`
	Timing           *NetworkTiming    `json:"timing,omitempty"`
	RedirectChain    []RedirectHop     `json:"redirect_chain,omitempty"`
	RequestHeaders   map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders  map[string]string `json:"response_headers,omitempty"`
}

// CookieInfo captures forensic cookie attributes from the browser context.
type CookieInfo struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"http_only"`
	Secure   bool   `json:"secure"`
	SameSite string `json:"same_site,omitempty"`
	Session  bool   `json:"session"`
}

// TLSCertInfo captures the leaf TLS certificate and handshake metadata.
type TLSCertInfo struct {
	Host              string    `json:"host"`
	Protocol          string    `json:"protocol,omitempty"`
	CipherSuite       string    `json:"cipher_suite,omitempty"`
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	SANs              []string  `json:"sans,omitempty"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	Verified          bool      `json:"verified"`
	VerifyError       string    `json:"verify_error,omitempty"`
}

// SecurityHeadersInfo grades the primary document's HTTP security headers.
type SecurityHeadersInfo struct {
	Grade   string            `json:"grade"`
	Score   int               `json:"score"`
	Present map[string]string `json:"present,omitempty"`
	Missing []string          `json:"missing,omitempty"`
}

// DNSRecordSet captures DNS records resolved for a domain.
type DNSRecordSet struct {
	Domain string   `json:"domain"`
	A      []string `json:"a,omitempty"`
	AAAA   []string `json:"aaaa,omitempty"`
	CNAME  string   `json:"cname,omitempty"`
	NS     []string `json:"ns,omitempty"`
	MX     []string `json:"mx,omitempty"`
	TXT    []string `json:"txt,omitempty"`
}

// DomainInfo holds WHOIS/RDAP registration metadata and discovered subdomains.
type DomainInfo struct {
	Domain      string   `json:"domain"`
	ApexDomain  string   `json:"apex_domain,omitempty"`
	Registrar   string   `json:"registrar,omitempty"`
	CreatedAt   string   `json:"created_at,omitempty"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	AgeDays     int      `json:"age_days,omitempty"`
	NameServers []string `json:"name_servers,omitempty"`
	Statuses    []string `json:"statuses,omitempty"`
	Subdomains  []string `json:"subdomains,omitempty"`
	Source      string   `json:"source,omitempty"`
}

// IPIntel holds ASN and GeoIP enrichment for a resolved IP address.
type IPIntel struct {
	IP          string `json:"ip"`
	ASN         string `json:"asn,omitempty"`
	ASName      string `json:"as_name,omitempty"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
}

// ConsoleEntry captures a browser console message or uncaught JS exception.
type ConsoleEntry struct {
	Type      string    `json:"type"`
	Text      string    `json:"text"`
	URL       string    `json:"url,omitempty"`
	Line      int       `json:"line,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// JSGlobal represents a non-standard property attached to the window object.
type JSGlobal struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

// FormInfo captures an HTML form's action and method from the rendered DOM.
type FormInfo struct {
	Action string `json:"action"`
	Method string `json:"method"`
}

// DataInfo holds raw collected engine datasets (populated in Phases 2-4).
type DataInfo struct {
	Requests        []NetworkTransaction `json:"requests,omitempty"`
	Cookies         []CookieInfo         `json:"cookies,omitempty"`
	TLS             *TLSCertInfo         `json:"tls,omitempty"`
	SecurityHeaders *SecurityHeadersInfo `json:"security_headers,omitempty"`
	DomainInfo      *DomainInfo          `json:"domain_info,omitempty"`
	DNS             []DNSRecordSet       `json:"dns,omitempty"`
	IPIntel         []IPIntel            `json:"ip_intel,omitempty"`
	Console         []ConsoleEntry       `json:"console,omitempty"`
	Globals         []JSGlobal           `json:"globals,omitempty"`
	Forms           []FormInfo           `json:"forms,omitempty"`
}

// ListsInfo holds deduplicated IOCs and technology fingerprints (populated in Phases 2-4).
type ListsInfo struct {
	Domains      []string `json:"domains,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	ASNs         []string `json:"asns,omitempty"`
	Countries    []string `json:"countries,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	Links        []string `json:"links,omitempty"`
}

// VerdictsInfo holds threat intelligence and heuristic verdicts (populated in Phase 5).
type VerdictsInfo struct {
	Malicious  bool     `json:"malicious"`
	Level      string   `json:"level"`
	Score      int      `json:"score"`
	Categories []string `json:"categories,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	VTDetected int      `json:"vt_detected,omitempty"`
}

