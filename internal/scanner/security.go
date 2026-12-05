package scanner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

// SecurityCollector implements Engine 3 (The Cryptographer):
// TLS certificate autopsy, security header grading, and cookie forensics.
type SecurityCollector struct{}

func (SecurityCollector) Name() string { return "security" }

func (SecurityCollector) Setup(_ context.Context, _ *rod.Page) error { return nil }

func (SecurityCollector) Collect(ctx context.Context, page *rod.Page, report *models.ForensicReport, _ string) error {
	if report.Data == nil {
		report.Data = &models.DataInfo{}
	}

	// 1. Cookie Forensics
	if cookiesRes, err := (proto.NetworkGetAllCookies{}).Call(page.Context(ctx)); err == nil && cookiesRes != nil {
		cookies := make([]models.CookieInfo, 0, len(cookiesRes.Cookies))
		for _, c := range cookiesRes.Cookies {
			var expires string
			if !c.Session && c.Expires > 0 {
				expires = time.Unix(int64(c.Expires), 0).UTC().Format(time.RFC3339)
			}
			cookies = append(cookies, models.CookieInfo{
				Name:     c.Name,
				Value:    c.Value,
				Domain:   c.Domain,
				Path:     c.Path,
				Expires:  expires,
				HTTPOnly: c.HTTPOnly,
				Secure:   c.Secure,
				SameSite: string(c.SameSite),
				Session:  c.Session,
			})
		}
		report.Data.Cookies = cookies
	}

	// 2. Security Header Grading (from primary Document response)
	if docHeaders := findDocumentHeaders(report); len(docHeaders) > 0 {
		report.Data.SecurityHeaders = gradeSecurityHeaders(docHeaders)
	}

	// 3. TLS Certificate Autopsy (for HTTPS targets)
	target := report.Task.FinalURL
	if target == "" {
		target = report.Task.URL
	}
	if parsed, err := url.Parse(target); err == nil && strings.EqualFold(parsed.Scheme, "https") && parsed.Hostname() != "" {
		if tlsInfo := inspectTLS(ctx, parsed.Hostname(), parsed.Port()); tlsInfo != nil {
			report.Data.TLS = tlsInfo
		}
	}

	return nil
}

func findDocumentHeaders(report *models.ForensicReport) map[string]string {
	if report.Data == nil {
		return nil
	}
	for _, tx := range report.Data.Requests {
		if strings.EqualFold(tx.ResourceType, "Document") && len(tx.ResponseHeaders) > 0 {
			return tx.ResponseHeaders
		}
	}
	return nil
}

func gradeSecurityHeaders(headers map[string]string) *models.SecurityHeadersInfo {
	lower := make(map[string]string, len(headers))
	for k, v := range headers {
		lower[strings.ToLower(k)] = v
	}

	type headerRule struct {
		name   string
		weight int
	}
	rules := []headerRule{
		{name: "Strict-Transport-Security", weight: 20},
		{name: "Content-Security-Policy", weight: 25},
		{name: "X-Frame-Options", weight: 15},
		{name: "X-Content-Type-Options", weight: 15},
		{name: "Referrer-Policy", weight: 15},
		{name: "Permissions-Policy", weight: 10},
	}

	present := make(map[string]string)
	var missing []string
	score := 0

	for _, r := range rules {
		if val, ok := lower[strings.ToLower(r.name)]; ok && strings.TrimSpace(val) != "" {
			present[r.name] = val
			score += r.weight
		} else {
			missing = append(missing, r.name)
		}
	}

	var grade string
	switch {
	case score >= 90:
		grade = "A+"
	case score >= 80:
		grade = "A"
	case score >= 65:
		grade = "B"
	case score >= 50:
		grade = "C"
	case score >= 30:
		grade = "D"
	default:
		grade = "F"
	}

	return &models.SecurityHeadersInfo{
		Grade:   grade,
		Score:   score,
		Present: present,
		Missing: missing,
	}
}

func inspectTLS(ctx context.Context, host, port string) *models.TLSCertInfo {
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	dialer := &net.Dialer{}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // Intentionally capture expired/self-signed certs for forensics
	})
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		return nil
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}

	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)

	sans := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}

	verified := true
	var verifyErr string
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
	}); err != nil {
		verified = false
		verifyErr = err.Error()
	}

	return &models.TLSCertInfo{
		Host:              host,
		Protocol:          tls.VersionName(state.Version),
		CipherSuite:       tls.CipherSuiteName(state.CipherSuite),
		Subject:           leaf.Subject.String(),
		Issuer:            leaf.Issuer.String(),
		NotBefore:         leaf.NotBefore.UTC(),
		NotAfter:          leaf.NotAfter.UTC(),
		SANs:              sans,
		SHA256Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		Verified:          verified,
		VerifyError:       verifyErr,
	}
}

