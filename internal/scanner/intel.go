package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/ryhnmhrdka/fennec/internal/models"
)

// IntelCollector implements Engine 2 (The Cartographer):
// DNS tree mapping, IPv4/IPv6 resolution, ASN lookup, and GeoIP enrichment.
type IntelCollector struct {
	Offline bool
}

func (IntelCollector) Name() string { return "intel" }

func (IntelCollector) Setup(_ context.Context, _ *rod.Page) error { return nil }

func (ic IntelCollector) Collect(ctx context.Context, _ *rod.Page, report *models.ForensicReport, _ string) error {
	if report.Data == nil {
		report.Data = &models.DataInfo{}
	}
	if report.Lists == nil {
		report.Lists = &models.ListsInfo{}
	}
	if report.Stats == nil {
		report.Stats = &models.StatsInfo{}
	}

	domains := report.Lists.Domains
	if len(domains) == 0 && report.Page.Domain != "" {
		domains = []string{report.Page.Domain}
	}

	// 1. DNS Tree Mapping (bounded to 25 domains for speed)
	if len(domains) > 25 {
		domains = domains[:25]
	}

	ipSet := make(map[string]struct{}, len(report.Lists.IPs))
	for _, ip := range report.Lists.IPs {
		ipSet[ip] = struct{}{}
	}

	dnsResults := resolveDomainsConcurrent(ctx, domains)
	for _, rec := range dnsResults {
		for _, a := range rec.A {
			ipSet[a] = struct{}{}
		}
		for _, aaaa := range rec.AAAA {
			ipSet[aaaa] = struct{}{}
		}
	}
	report.Data.DNS = dnsResults

	allIPs := sortedKeys(ipSet)
	report.Lists.IPs = allIPs
	report.Stats.IPs = len(allIPs)

	if report.Page.Domain != "" {
		report.Data.DomainInfo = collectDomainIntel(ctx, report.Page.Domain, report.Lists.Domains, dnsResults, ic.Offline)
	}

	if ic.Offline {
		return nil
	}

	// 2. ASN & GeoIP Enrichment for public IPs (bounded to 20 IPs)
	var publicIPs []string
	for _, ipStr := range allIPs {
		if isPublicIP(ipStr) {
			publicIPs = append(publicIPs, ipStr)
		}
	}
	if len(publicIPs) > 20 {
		publicIPs = publicIPs[:20]
	}

	intelResults := enrichIPsConcurrent(ctx, publicIPs)
	report.Data.IPIntel = intelResults

	asnSet := make(map[string]struct{})
	countrySet := make(map[string]struct{})
	for _, item := range intelResults {
		if item.ASN != "" {
			label := item.ASN
			if item.ASName != "" {
				label = item.ASN + " " + item.ASName
			}
			asnSet[label] = struct{}{}
		}
		if item.Country != "" {
			countrySet[item.Country] = struct{}{}
		}
	}

	report.Lists.ASNs = sortedKeys(asnSet)
	report.Lists.Countries = sortedKeys(countrySet)
	report.Stats.Countries = len(report.Lists.Countries)

	return nil
}

func resolveDomainsConcurrent(ctx context.Context, domains []string) []models.DNSRecordSet {
	if len(domains) == 0 {
		return nil
	}

	resolver := &net.Resolver{}
	results := make([]models.DNSRecordSet, len(domains))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup

	for idx, domain := range domains {
		if net.ParseIP(domain) != nil {
			continue
		}
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			dCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()

			rec := models.DNSRecordSet{Domain: d}

			if addrs, err := resolver.LookupIPAddr(dCtx, d); err == nil {
				for _, addr := range addrs {
					if addr.IP.To4() != nil {
						rec.A = append(rec.A, addr.IP.String())
					} else {
						rec.AAAA = append(rec.AAAA, addr.IP.String())
					}
				}
				sort.Strings(rec.A)
				sort.Strings(rec.AAAA)
			}

			if cname, err := resolver.LookupCNAME(dCtx, d); err == nil {
				cname = strings.TrimSuffix(cname, ".")
				if cname != "" && !strings.EqualFold(cname, d) {
					rec.CNAME = cname
				}
			}

			if mxs, err := resolver.LookupMX(dCtx, d); err == nil {
				for _, mx := range mxs {
					rec.MX = append(rec.MX, fmt.Sprintf("%d %s", mx.Pref, strings.TrimSuffix(mx.Host, ".")))
				}
			}

			if nss, err := resolver.LookupNS(dCtx, d); err == nil {
				for _, ns := range nss {
					rec.NS = append(rec.NS, strings.TrimSuffix(ns.Host, "."))
				}
				sort.Strings(rec.NS)
			}

			if txts, err := resolver.LookupTXT(dCtx, d); err == nil && len(txts) > 0 {
				rec.TXT = txts
			}

			results[i] = rec
		}(idx, domain)
	}
	wg.Wait()

	filtered := make([]models.DNSRecordSet, 0, len(results))
	for _, r := range results {
		if r.Domain != "" {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func enrichIPsConcurrent(ctx context.Context, ips []string) []models.IPIntel {
	if len(ips) == 0 {
		return nil
	}

	results := make([]models.IPIntel, len(ips))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	httpClient := &http.Client{Timeout: 2 * time.Second}
	resolver := &net.Resolver{}

	for idx, ip := range ips {
		wg.Add(1)
		go func(i int, targetIP string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			info := models.IPIntel{IP: targetIP}

			// Try Team Cymru DNS for ASN
			if asn, asName := lookupCymruASN(ctx, resolver, targetIP); asn != "" {
				info.ASN = asn
				info.ASName = asName
			}

			// Try ip-api.com for GeoIP (City/Country)
			enrichGeoIP(ctx, httpClient, &info)

			results[i] = info
		}(idx, ip)
	}
	wg.Wait()
	return results
}

func lookupCymruASN(ctx context.Context, resolver *net.Resolver, ipStr string) (string, string) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", ""
	}

	var query string
	if v4 := ip.To4(); v4 != nil {
		query = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0])
	} else {
		v6 := ip.To16()
		var nibbles []string
		for i := len(v6) - 1; i >= 0; i-- {
			nibbles = append(nibbles, fmt.Sprintf("%x", v6[i]&0x0f), fmt.Sprintf("%x", v6[i]>>4))
		}
		query = strings.Join(nibbles, ".") + ".origin6.asn.cymru.com"
	}

	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	txts, err := resolver.LookupTXT(qCtx, query)
	if err != nil || len(txts) == 0 {
		return "", ""
	}

	parts := strings.Split(txts[0], "|")
	if len(parts) == 0 {
		return "", ""
	}
	asnNum := strings.Fields(strings.TrimSpace(parts[0]))
	if len(asnNum) == 0 {
		return "", ""
	}
	asn := "AS" + asnNum[0]

	var asName string
	if nameTxts, err := resolver.LookupTXT(qCtx, asn+".asn.cymru.com"); err == nil && len(nameTxts) > 0 {
		nameParts := strings.Split(nameTxts[0], "|")
		if len(nameParts) >= 5 {
			asName = strings.TrimSpace(nameParts[4])
		}
	}
	return asn, asName
}

func enrichGeoIP(ctx context.Context, client *http.Client, info *models.IPIntel) {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	endpoint := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,country,countryCode,city,as", info.IP)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return
	}
	var payload struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		AS          string `json:"as"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || payload.Status != "success" {
		return
	}

	info.Country = payload.Country
	info.CountryCode = payload.CountryCode
	info.City = payload.City
	if info.ASN == "" && payload.AS != "" {
		fields := strings.SplitN(payload.AS, " ", 2)
		info.ASN = fields[0]
		if len(fields) == 2 {
			info.ASName = fields[1]
		}
	}
}

func isPublicIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified()
}

