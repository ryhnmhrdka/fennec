package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ryhnmhrdka/fennec/internal/models"
)

func collectDomainIntel(ctx context.Context, primaryDomain string, observedDomains []string, dnsRecords []models.DNSRecordSet, offline bool) *models.DomainInfo {
	if net.ParseIP(primaryDomain) != nil || strings.EqualFold(primaryDomain, "localhost") || !strings.Contains(primaryDomain, ".") {
		return nil
	}

	apex := extractApexDomain(primaryDomain)
	info := &models.DomainInfo{
		Domain:     primaryDomain,
		ApexDomain: apex,
	}

	nsSet := make(map[string]struct{})
	for _, rec := range dnsRecords {
		if strings.EqualFold(rec.Domain, primaryDomain) || strings.EqualFold(rec.Domain, apex) {
			for _, ns := range rec.NS {
				nsSet[strings.ToLower(ns)] = struct{}{}
			}
		}
	}

	subSet := make(map[string]struct{})
	for _, d := range observedDomains {
		ld := strings.ToLower(strings.TrimSuffix(d, "."))
		if ld != apex && strings.HasSuffix(ld, "."+apex) {
			subSet[ld] = struct{}{}
		}
	}

	if !offline {
		var wg sync.WaitGroup
		var rdapInfo *models.DomainInfo
		var ctSubs []string

		wg.Add(2)
		go func() {
			defer wg.Done()
			rdapInfo = fetchRDAP(ctx, apex)
			if rdapInfo == nil || (rdapInfo.Registrar == "" && rdapInfo.CreatedAt == "") {
				if whoisInfo := fetchWHOIS(ctx, apex); whoisInfo != nil {
					if rdapInfo == nil {
						rdapInfo = whoisInfo
					} else {
						if rdapInfo.Registrar == "" {
							rdapInfo.Registrar = whoisInfo.Registrar
						}
						if rdapInfo.CreatedAt == "" {
							rdapInfo.CreatedAt = whoisInfo.CreatedAt
							rdapInfo.AgeDays = whoisInfo.AgeDays
						}
						if rdapInfo.ExpiresAt == "" {
							rdapInfo.ExpiresAt = whoisInfo.ExpiresAt
						}
					}
				}
			}
		}()
		go func() {
			defer wg.Done()
			ctSubs = fetchAllSubdomains(ctx, apex)
		}()
		wg.Wait()

		if rdapInfo != nil {
			info.Registrar = rdapInfo.Registrar
			info.CreatedAt = rdapInfo.CreatedAt
			info.UpdatedAt = rdapInfo.UpdatedAt
			info.ExpiresAt = rdapInfo.ExpiresAt
			info.AgeDays = rdapInfo.AgeDays
			info.Statuses = rdapInfo.Statuses
			info.Source = rdapInfo.Source
			for _, ns := range rdapInfo.NameServers {
				nsSet[strings.ToLower(ns)] = struct{}{}
			}
		}
		for _, sub := range ctSubs {
			subSet[sub] = struct{}{}
		}
	}

	info.NameServers = sortedKeys(nsSet)
	subs := sortedKeys(subSet)
	if len(subs) > 100 {
		subs = subs[:100]
	}
	info.Subdomains = subs

	return info
}

// extractApexDomain extracts the registrable domain (handling common 2-level ccTLDs).
func extractApexDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}

	twoLevelSLDs := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"co.id": true, "or.id": true, "ac.id": true, "go.id": true, "web.id": true, "my.id": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.br": true, "com.sg": true, "com.my": true, "co.in": true,
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevelSLDs[lastTwo] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return lastTwo
}

func fetchRDAP(ctx context.Context, apex string) *models.DomainInfo {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://rdap.org/domain/"+apex, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")

	resp, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil
	}
	return parseRDAPResponse(body)
}

func parseRDAPResponse(body []byte) *models.DomainInfo {
	var raw struct {
		Status []string `json:"status"`
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Nameservers []struct {
			LDHName string `json:"ldhName"`
		} `json:"nameservers"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}

	info := &models.DomainInfo{
		Statuses: raw.Status,
		Source:   "RDAP",
	}

	for _, ev := range raw.Events {
		switch strings.ToLower(ev.Action) {
		case "registration":
			info.CreatedAt = ev.Date
			if t, err := parseFlexibleTime(ev.Date); err == nil {
				info.AgeDays = int(time.Since(t).Hours() / 24)
			}
		case "last changed", "last update of rdap database":
			if info.UpdatedAt == "" {
				info.UpdatedAt = ev.Date
			}
		case "expiration":
			info.ExpiresAt = ev.Date
		}
	}

	for _, ns := range raw.Nameservers {
		if ns.LDHName != "" {
			info.NameServers = append(info.NameServers, strings.ToLower(strings.TrimSuffix(ns.LDHName, ".")))
		}
	}

	for _, ent := range raw.Entities {
		isRegistrar := false
		for _, r := range ent.Roles {
			if strings.EqualFold(r, "registrar") {
				isRegistrar = true
				break
			}
		}
		if isRegistrar {
			if name := extractVCardFN(ent.VCardArray); name != "" {
				info.Registrar = name
				break
			}
		}
	}

	return info
}

func extractVCardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		arr, ok := p.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		if key, ok := arr[0].(string); ok && strings.EqualFold(key, "fn") {
			if val, ok := arr[3].(string); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

func fetchWHOIS(ctx context.Context, apex string) *models.DomainInfo {
	ianaResp := queryWHOISServer(ctx, "whois.iana.org:43", apex)
	if ianaResp == "" {
		return nil
	}

	var refer string
	sc := bufio.NewScanner(strings.NewReader(ianaResp))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(strings.ToLower(line), "refer:") {
			refer = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			break
		}
	}
	if refer == "" {
		return nil
	}

	raw := queryWHOISServer(ctx, net.JoinHostPort(refer, "43"), apex)
	if raw == "" {
		return nil
	}
	return parseWHOISText(raw)
}

func queryWHOISServer(ctx context.Context, addr, query string) string {
	dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(dCtx, "tcp", addr)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := fmt.Fprintf(conn, "%s\r\n", query); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(conn, 256*1024))
	if err != nil {
		return ""
	}
	return string(b)
}

func parseWHOISText(raw string) *models.DomainInfo {
	info := &models.DomainInfo{Source: "WHOIS"}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		if val == "" {
			continue
		}

		switch key {
		case "registrar", "sponsoring registrar":
			if info.Registrar == "" {
				info.Registrar = val
			}
		case "creation date", "created", "created on", "registered on":
			if info.CreatedAt == "" {
				info.CreatedAt = val
				if t, err := parseFlexibleTime(val); err == nil {
					info.AgeDays = int(time.Since(t).Hours() / 24)
				}
			}
		case "registry expiry date", "registrar registration expiration date", "expiration date", "expires on":
			if info.ExpiresAt == "" {
				info.ExpiresAt = val
			}
		case "name server", "nserver":
			ns := strings.Fields(strings.ToLower(val))[0]
			info.NameServers = append(info.NameServers, strings.TrimSuffix(ns, "."))
		}
	}
	return info
}

func fetchAllSubdomains(ctx context.Context, apex string) []string {
	var wg sync.WaitGroup
	var mu sync.Mutex
	set := make(map[string]struct{})

	add := func(subs []string) {
		if len(subs) == 0 {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, s := range subs {
			clean := normalizeSubdomain(s, apex)
			if clean != "" {
				set[clean] = struct{}{}
			}
		}
	}

	wg.Add(4)
	go func() { defer wg.Done(); add(fetchHackerTargetSubdomains(ctx, apex)) }()
	go func() { defer wg.Done(); add(fetchCertSpotterSubdomains(ctx, apex)) }()
	go func() { defer wg.Done(); add(fetchSubdomainCenter(ctx, apex)) }()
	go func() { defer wg.Done(); add(fetchCTSubdomains(ctx, apex)) }()
	wg.Wait()

	return sortedKeys(set)
}

func normalizeSubdomain(raw, apex string) string {
	sub := strings.ToLower(strings.TrimSpace(raw))
	sub = strings.TrimPrefix(sub, "*.")
	sub = strings.TrimSuffix(sub, ".")
	if sub == "" || sub == apex || !strings.HasSuffix(sub, "."+apex) {
		return ""
	}
	if strings.ContainsAny(sub, " \t\r\n/\\@") {
		return ""
	}
	return sub
}

func fetchHackerTargetSubdomains(ctx context.Context, apex string) []string {
	body := fetchText(ctx, "https://api.hackertarget.com/hostsearch/?q="+apex, 4*time.Second)
	if body == "" || strings.HasPrefix(strings.ToLower(body), "error") || strings.Contains(strings.ToLower(body), "api count exceeded") {
		return nil
	}
	return parseHackerTarget(body)
}

func parseHackerTarget(body string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		if parts[0] != "" {
			out = append(out, parts[0])
		}
	}
	return out
}

func fetchCertSpotterSubdomains(ctx context.Context, apex string) []string {
	endpoint := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", apex)
	body := fetchText(ctx, endpoint, 5*time.Second)
	if body == "" {
		return nil
	}
	return parseCertSpotter([]byte(body))
}

func parseCertSpotter(body []byte) []string {
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.DNSNames...)
	}
	return out
}

func fetchSubdomainCenter(ctx context.Context, apex string) []string {
	body := fetchText(ctx, "https://api.subdomain.center/?domain="+apex, 5*time.Second)
	if body == "" {
		return nil
	}
	var subs []string
	if err := json.Unmarshal([]byte(body), &subs); err != nil {
		return nil
	}
	return subs
}

func fetchCTSubdomains(ctx context.Context, apex string) []string {
	endpoint := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", apex)
	body := fetchText(ctx, endpoint, 10*time.Second)
	if body == "" {
		return nil
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		return nil
	}

	var out []string
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			out = append(out, line)
		}
	}
	return out
}

func fetchText(ctx context.Context, endpoint string, timeout time.Duration) string {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Fennec-Forensic-Scanner/1.0")

	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ""
	}

	b, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return ""
	}
	return string(b)
}

func parseFlexibleTime(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, strings.TrimSpace(raw)); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized time format: %s", raw)
}

