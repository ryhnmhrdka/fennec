package scanner

import (
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ryhnmhrdka/fennec/internal/models"
)

type htmlSubdomainRow struct {
	Index    int
	Name     string
	Observed bool
}

type htmlReportView struct {
	*models.ForensicReport
	TargetDNS   []models.DNSRecordSet
	ExternalDNS []models.DNSRecordSet
	Subdomains  []htmlSubdomainRow
}

func buildHTMLReportView(r *models.ForensicReport) htmlReportView {
	view := htmlReportView{ForensicReport: r}

	var apex string
	if r.Data != nil && r.Data.DomainInfo != nil {
		apex = strings.ToLower(r.Data.DomainInfo.ApexDomain)
	}
	if apex == "" && r.Page.Domain != "" {
		apex = extractApexDomain(r.Page.Domain)
	}

	observedSet := make(map[string]bool)
	if r.Lists != nil {
		for _, d := range r.Lists.Domains {
			observedSet[strings.ToLower(d)] = true
		}
	}

	if r.Data != nil {
		for _, rec := range r.Data.DNS {
			ld := strings.ToLower(rec.Domain)
			if apex != "" && (ld == apex || strings.HasSuffix(ld, "."+apex) || strings.EqualFold(rec.Domain, r.Page.Domain)) {
				view.TargetDNS = append(view.TargetDNS, rec)
			} else {
				view.ExternalDNS = append(view.ExternalDNS, rec)
			}
		}
		sort.Slice(view.TargetDNS, func(i, j int) bool {
			return strings.ToLower(view.TargetDNS[i].Domain) < strings.ToLower(view.TargetDNS[j].Domain)
		})
		sort.Slice(view.ExternalDNS, func(i, j int) bool {
			return strings.ToLower(view.ExternalDNS[i].Domain) < strings.ToLower(view.ExternalDNS[j].Domain)
		})

		if r.Data.DomainInfo != nil {
			for i, sub := range r.Data.DomainInfo.Subdomains {
				view.Subdomains = append(view.Subdomains, htmlSubdomainRow{
					Index:    i + 1,
					Name:     sub,
					Observed: observedSet[strings.ToLower(sub)],
				})
			}
		}
	}

	return view
}

var reportHTMLTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<script>
try {
  var saved = localStorage.getItem("color-scheme");
  if (saved === "light" || saved === "dark") {
    document.querySelector('meta[name="color-scheme"]').content = saved;
  }
} catch (_) {}
</script>
<title>Fennec Forensic Report — {{.Page.Domain}}</title>
<style>
  :root {
    --bg-light: #f5f7fb;
    --bg-dark: #0b0d13;
    --surface-light: #ffffff;
    --surface-dark: #131620;
    --surface-2-light: #eef1f6;
    --surface-2-dark: #1b1f2d;
    --border-light: #dbe1ec;
    --border-dark: #262c3d;
    --text-light: #111521;
    --text-dark: #e8ecf4;
    --muted-light: #4f586e;
    --muted-dark: #939eb6;
    --accent-light: #c84b00;
    --accent-dark: #ff8a3d;
    --ok-light: #107840;
    --ok-dark: #3dd68c;
    --warn-light: #966300;
    --warn-dark: #f5c451;
    --bad-light: #bd2828;
    --bad-dark: #ff6b6b;

    --bg: var(--bg-light);
    --surface: var(--surface-light);
    --surface-2: var(--surface-2-light);
    --border: var(--border-light);
    --text: var(--text-light);
    --muted: var(--muted-light);
    --accent: var(--accent-light);
    --ok: var(--ok-light);
    --warn: var(--warn-light);
    --bad: var(--bad-light);

    color-scheme: light dark;
    accent-color: var(--accent);
    scrollbar-color: var(--muted) var(--surface-2);
  }

  @media (prefers-color-scheme: dark) {
    :root {
      --bg: var(--bg-dark);
      --surface: var(--surface-dark);
      --surface-2: var(--surface-2-dark);
      --border: var(--border-dark);
      --text: var(--text-dark);
      --muted: var(--muted-dark);
      --accent: var(--accent-dark);
      --ok: var(--ok-dark);
      --warn: var(--warn-dark);
      --bad: var(--bad-dark);
    }
  }

  @supports (color: light-dark(white, black)) {
    :root {
      --bg: light-dark(var(--bg-light), var(--bg-dark));
      --surface: light-dark(var(--surface-light), var(--surface-dark));
      --surface-2: light-dark(var(--surface-2-light), var(--surface-2-dark));
      --border: light-dark(var(--border-light), var(--border-dark));
      --text: light-dark(var(--text-light), var(--text-dark));
      --muted: light-dark(var(--muted-light), var(--muted-dark));
      --accent: light-dark(var(--accent-light), var(--accent-dark));
      --ok: light-dark(var(--ok-light), var(--ok-dark));
      --warn: light-dark(var(--warn-light), var(--warn-dark));
      --bad: light-dark(var(--bad-light), var(--bad-dark));
    }
  }

  :root:has(> head > meta[name="color-scheme"][content="dark"]) { color-scheme: dark; }
  :root:has(> head > meta[name="color-scheme"][content="light"]) { color-scheme: light; }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    font-size: 14px;
  }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }

  .icon { width: 16px; height: 16px; flex: none; stroke: currentColor; fill: none; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
  .wrap { max-width: 1320px; margin-inline: auto; padding: 20px 24px 48px; }

  .topbar {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    flex-wrap: wrap;
    padding-block-end: 16px;
    border-block-end: 1px solid var(--border);
    margin-block-end: 20px;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand-mark {
    display: inline-grid;
    place-items: center;
    width: 32px;
    height: 32px;
    border-radius: 8px;
    background: color-mix(in oklab, var(--accent) 14%, transparent);
    color: var(--accent);
    border: 1px solid color-mix(in oklab, var(--accent) 35%, transparent);
  }
  .brand h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.015em; }
  .target-url { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: var(--muted); word-break: break-all; margin-top: 4px; }
  .topbar-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }

  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 11px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    border: 1px solid currentColor;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  .badge-clean { color: var(--ok); background: color-mix(in oklab, var(--ok) 12%, transparent); }
  .badge-suspicious { color: var(--warn); background: color-mix(in oklab, var(--warn) 14%, transparent); }
  .badge-malicious { color: var(--bad); background: color-mix(in oklab, var(--bad) 14%, transparent); }
  .badge-neutral { color: var(--muted); background: var(--surface-2); border-color: var(--border); text-transform: none; font-weight: 600; }

  .btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-block-size: 36px;
    padding: 6px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    font: inherit;
    font-size: 0.84rem;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 150ms ease, border-color 150ms ease;
  }
  .btn:hover { background: var(--surface-2); }
  .btn-sm { min-block-size: 28px; padding: 3px 8px; font-size: 0.76rem; }
  .btn:focus-visible, [role="tab"]:focus-visible, th button:focus-visible, input:focus-visible, summary:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
    gap: 12px;
    margin-block-end: 20px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    margin-block-end: 16px;
  }
  .kpi-grid .card { margin-block-end: 0; }
  .stat-lbl { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }
  .stat-val { font-size: 1.45rem; font-weight: 700; margin: 4px 0 2px; font-variant-numeric: tabular-nums; }
  .stat-sub { font-size: 0.8rem; color: var(--muted); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.81rem; }

  h2 { margin: 0 0 12px; font-size: 1rem; display: flex; align-items: center; gap: 8px; }
  h2 .count { font-size: 0.78rem; font-weight: 600; color: var(--muted); background: var(--surface-2); border: 1px solid var(--border); padding: 1px 8px; border-radius: 999px; }

  .tablist {
    display: flex;
    gap: 4px;
    overflow-x: auto;
    border-block-end: 1px solid var(--border);
    margin-block-end: 20px;
    scroll-snap-type: inline proximity;
    scrollbar-width: none;
  }
  .tablist::-webkit-scrollbar { display: none; }
  [role="tab"] {
    flex: none;
    position: relative;
    scroll-snap-align: start;
    background: transparent;
    border: 0;
    color: var(--muted);
    font: inherit;
    font-size: 0.88rem;
    font-weight: 600;
    padding: 10px 14px;
    min-block-size: 40px;
    cursor: pointer;
    white-space: nowrap;
    transition: color 150ms ease;
  }
  [role="tab"]:hover { color: var(--text); }
  [role="tab"][aria-selected="true"] { color: var(--accent); }
  [role="tab"][aria-selected="true"]::after {
    content: "";
    position: absolute;
    inset: auto 0 0;
    border-block-end: 3px solid var(--accent);
  }

  .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
  .pill-list { display: flex; flex-wrap: wrap; gap: 6px; }
  .pill { display: inline-block; background: var(--surface-2); border: 1px solid var(--border); padding: 3px 9px; border-radius: 6px; font-size: 0.79rem; }

  .shot-btn {
    display: block;
    width: 100%;
    padding: 0;
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    background: var(--surface-2);
    cursor: zoom-in;
  }
  .shot-btn img { display: block; width: 100%; max-height: 460px; object-fit: cover; object-position: top; }
  .shot-hint { font-size: 0.79rem; color: var(--muted); margin-top: 8px; }

  .toolbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin-block-end: 12px;
  }
  .search-input {
    min-inline-size: min(290px, 100%);
    min-block-size: 36px;
    padding: 6px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font: inherit;
    font-size: 0.84rem;
  }

  .table-wrapper {
    overflow: auto;
    max-inline-size: 100%;
    max-block-size: min(540px, 72vh);
    border: 1px solid var(--border);
    border-radius: 10px;
    container-type: inline-size;
  }
  table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    font-size: 0.83rem;
  }
  caption {
    text-align: left;
    padding: 9px 12px;
    font-weight: 600;
    color: var(--muted);
    background: var(--surface-2);
    border-block-end: 1px solid var(--border);
  }
  thead th {
    position: sticky;
    inset-block-start: 0;
    z-index: 2;
    background: var(--surface-2);
    color: var(--muted);
    font-weight: 600;
    text-align: left;
    padding: 9px 12px;
    border-block-end: 1px solid var(--border);
    white-space: nowrap;
  }
  thead th:has(> button) { padding: 0; }
  thead th > button {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    width: 100%;
    min-block-size: 36px;
    padding: 9px 12px;
    border: 0;
    background: transparent;
    color: inherit;
    font: inherit;
    font-weight: 600;
    cursor: pointer;
    text-align: left;
  }
  thead th > button::after { content: "↕"; opacity: 0.45; font-size: 0.78rem; }
  thead th[aria-sort="ascending"] > button { color: var(--accent); }
  thead th[aria-sort="ascending"] > button::after { content: "↑"; opacity: 1; }
  thead th[aria-sort="descending"] > button { color: var(--accent); }
  thead th[aria-sort="descending"] > button::after { content: "↓"; opacity: 1; }

  tbody td, tbody th {
    padding: 8px 12px;
    border-block-end: 1px solid var(--border);
    vertical-align: top;
    word-break: break-word;
  }
  tbody tr:hover { background: var(--surface-2); }

  .rec-stack { display: flex; flex-direction: column; gap: 3px; }
  .rec-item { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.79rem; }
  details.txt-details summary { cursor: pointer; color: var(--accent); font-size: 0.79rem; font-weight: 600; }
  details.txt-details ul { margin: 6px 0 0; padding-inline-start: 16px; }
  details.txt-details li { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.77rem; margin-bottom: 3px; }

  @container (width < 600px) {
    .responsive-table table,
    .responsive-table thead,
    .responsive-table tbody,
    .responsive-table tr,
    .responsive-table th,
    .responsive-table td { display: block; }
    .responsive-table thead { display: none; }
    .responsive-table tr { margin-block-end: 12px; border: 1px solid var(--border); border-radius: 8px; padding: 6px; }
    .responsive-table td { border: 0; padding: 4px 8px; }
    .responsive-table td[data-label]::before {
      content: attr(data-label) ": ";
      font-weight: 600;
      color: var(--muted);
    }
  }

  dialog#shot-dialog {
    max-width: min(94vw, 1400px);
    max-height: 92vh;
    padding: 0;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--surface);
    color: var(--text);
  }
  dialog:modal { overscroll-behavior: contain; }
  dialog::backdrop {
    background: rgb(0 0 0 / 0.72);
    backdrop-filter: blur(3px);
    overflow: hidden;
    overscroll-behavior: contain;
  }
  .dialog-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 12px 16px;
    border-block-end: 1px solid var(--border);
  }
  .dialog-head h1 { margin: 0; font-size: 1rem; }
  .dialog-body { padding: 12px; overflow: auto; max-height: calc(92vh - 60px); }
  .dialog-body img { display: block; max-width: 100%; height: auto; border-radius: 6px; }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; animation: none !important; }
  }
  @media (forced-colors: active) {
    .badge, .card, .btn, .pill { border: 1px solid CanvasText; }
    [role="tab"][aria-selected="true"]::after { border-block-end-color: Highlight; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="topbar">
    <div>
      <div class="brand">
        <h1>🦊 Fennec Forensic Report</h1>
      </div>
      <div class="target-url">{{.Task.FinalURL}}</div>
    </div>
    <div class="topbar-actions">
      {{if .Verdicts}}
        <span class="badge badge-{{.Verdicts.Level}}">
          <span>{{.Verdicts.Level}} ({{.Verdicts.Score}}/100)</span>
        </span>
      {{end}}
      <button type="button" class="btn" id="theme-toggle" aria-label="Toggle color theme">
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>
        <span id="theme-label">Theme</span>
      </button>
    </div>
  </header>

  <section class="kpi-grid" aria-label="Scan summary metrics">
    <div class="card">
      <div class="stat-lbl">Target &amp; Status</div>
      <div class="stat-val">{{.Page.Status}}</div>
      <div class="stat-sub mono">{{.Page.Domain}}</div>
    </div>
    {{if .Stats}}
    <div class="card">
      <div class="stat-lbl">Network Traffic</div>
      <div class="stat-val">{{.Stats.Requests}} reqs</div>
      <div class="stat-sub">{{printf "%.0f" .Stats.HTTPSPercent}}% HTTPS &bull; {{printf "%.0f" .Stats.IPv6Percent}}% IPv6</div>
    </div>
    <div class="card">
      <div class="stat-lbl">Infrastructure</div>
      <div class="stat-val">{{.Stats.Domains}} / {{.Stats.IPs}}</div>
      <div class="stat-sub">Domains / IPs &bull; {{.Stats.Countries}} countries</div>
    </div>
    {{end}}
    <div class="card">
      <div class="stat-lbl">Domain Age &amp; Subdomains</div>
      <div class="stat-val">{{if and .Data .Data.DomainInfo (gt .Data.DomainInfo.AgeDays 0)}}{{.Data.DomainInfo.AgeDays}}d{{else}}N/A{{end}}</div>
      <div class="stat-sub">{{len .Subdomains}} subdomains discovered</div>
    </div>
  </section>

  <div class="tabs">
    <div class="tablist" role="tablist" aria-label="Forensic report sections">
      <button type="button" role="tab" id="tab-overview" aria-selected="true" tabindex="0">Overview</button>
      <button type="button" role="tab" id="tab-intel" aria-selected="false" tabindex="-1">Domain, DNS &amp; Subdomains ({{len .Subdomains}})</button>
      <button type="button" role="tab" id="tab-network" aria-selected="false" tabindex="-1">Network{{if and .Data .Data.Requests}} ({{len .Data.Requests}}){{end}}</button>
      <button type="button" role="tab" id="tab-security" aria-selected="false" tabindex="-1">TLS &amp; Security</button>
      <button type="button" role="tab" id="tab-js" aria-selected="false" tabindex="-1">JS &amp; Console</button>
    </div>

    <div role="tabpanel" id="panel-overview" aria-labelledby="tab-overview" tabindex="0">
      <div class="two-col">
        <div class="card">
          <h2>
            <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/></svg>
            Rendered Screenshot
          </h2>
          <button type="button" class="shot-btn" id="open-shot" aria-label="Open full-size screenshot">
            <img src="screenshot.png" alt="Full-page rendered screenshot of {{.Page.Domain}}">
          </button>
          <div class="shot-hint">Click screenshot to inspect full resolution. Duration: {{.Task.DurationMs}} ms &bull; DOM: {{.Page.DOMSizeBytes}} bytes.</div>
        </div>

        <div>
          {{if and .Verdicts .Verdicts.Reasons}}
          <div class="card">
            <h2>
              <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4m0 4h.01"/></svg>
              Verdict Signals
            </h2>
            <ul>{{range .Verdicts.Reasons}}<li>{{.}}</li>{{end}}</ul>
          </div>
          {{end}}

          <div class="card">
            <h2>
              <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5M2 12l10 5 10-5"/></svg>
              Tech Stack &amp; Infrastructure
            </h2>
            <p><strong>Technologies:</strong></p>
            <div class="pill-list">
              {{if .Lists}}{{range .Lists.Technologies}}<span class="pill">{{.}}</span>{{else}}<span class="stat-sub">None detected</span>{{end}}{{end}}
            </div>
            {{if and .Lists .Lists.ASNs}}
            <p style="margin-top:12px"><strong>ASNs:</strong></p>
            <div class="pill-list">{{range .Lists.ASNs}}<span class="pill mono">{{.}}</span>{{end}}</div>
            {{end}}
            {{if and .Lists .Lists.Countries}}
            <p style="margin-top:12px"><strong>Countries:</strong></p>
            <div class="pill-list">{{range .Lists.Countries}}<span class="pill">{{.}}</span>{{end}}</div>
            {{end}}
          </div>

          {{if and .Lists .Lists.Links}}
          <div class="card">
            <h2>Outbound Links <span class="count">{{len .Lists.Links}}</span></h2>
            <div class="table-wrapper" style="max-block-size:220px">
              <table>
                <tbody>
                  {{range .Lists.Links}}<tr><td class="mono">{{.}}</td></tr>{{end}}
                </tbody>
              </table>
            </div>
          </div>
          {{end}}
        </div>
      </div>
    </div>

    <div role="tabpanel" id="panel-intel" aria-labelledby="tab-intel" hidden="until-found">
      {{if and .Data .Data.DomainInfo}}
      <div class="two-col">
        <div class="card">
          <h2>
            <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
            Domain Registration ({{.Data.DomainInfo.ApexDomain}})
          </h2>
          <table>
            {{if .Data.DomainInfo.Registrar}}<tr><th>Registrar</th><td>{{.Data.DomainInfo.Registrar}}</td></tr>{{end}}
            {{if gt .Data.DomainInfo.AgeDays 0}}<tr><th>Domain Age</th><td><strong>{{.Data.DomainInfo.AgeDays}} days</strong></td></tr>{{end}}
            {{if .Data.DomainInfo.CreatedAt}}<tr><th>Created</th><td class="mono">{{.Data.DomainInfo.CreatedAt}}</td></tr>{{end}}
            {{if .Data.DomainInfo.ExpiresAt}}<tr><th>Expires</th><td class="mono">{{.Data.DomainInfo.ExpiresAt}}</td></tr>{{end}}
            {{if .Data.DomainInfo.NameServers}}<tr><th>Nameservers</th><td><div class="rec-stack">{{range .Data.DomainInfo.NameServers}}<span class="rec-item">{{.}}</span>{{end}}</div></td></tr>{{end}}
            {{if .Data.DomainInfo.Statuses}}<tr><th>Status</th><td><div class="pill-list">{{range .Data.DomainInfo.Statuses}}<span class="pill mono">{{.}}</span>{{end}}</div></td></tr>{{end}}
            {{if .Data.DomainInfo.Source}}<tr><th>Source</th><td><span class="badge badge-neutral">{{.Data.DomainInfo.Source}}</span></td></tr>{{end}}
          </table>
        </div>

        <div class="card">
          <div class="toolbar">
            <h2 style="margin:0">Discovered Subdomains <span class="count">{{len .Subdomains}}</span></h2>
            <input type="search" class="search-input" id="sub-filter" placeholder="Filter subdomains..." aria-label="Filter discovered subdomains">
          </div>
          {{if .Subdomains}}
          <div tabindex="0" role="region" aria-label="Discovered subdomains list" class="table-wrapper" style="max-block-size:320px">
            <table id="sub-table">
              <thead><tr><th style="width:48px">#</th><th>Subdomain</th><th style="width:120px">Discovery</th><th style="width:76px">Action</th></tr></thead>
              <tbody>
                {{range .Subdomains}}
                <tr>
                  <td class="mono">{{.Index}}</td>
                  <td class="mono">{{.Name}}</td>
                  <td>{{if .Observed}}<span class="badge badge-clean">Active</span>{{else}}<span class="badge badge-neutral">Passive</span>{{end}}</td>
                  <td><button type="button" class="btn btn-sm copy-btn" data-copy="{{.Name}}">Copy</button></td>
                </tr>
                {{end}}
              </tbody>
            </table>
          </div>
          {{else}}<p class="stat-sub">No subdomains discovered (or offline mode enabled).</p>{{end}}
        </div>
      </div>
      {{end}}

      <div class="card">
        <h2>Target Domain DNS Records <span class="count">{{len .TargetDNS}}</span></h2>
        {{if .TargetDNS}}
        <div tabindex="0" role="region" aria-label="Target domain DNS records" class="table-wrapper responsive-table">
          <table>
            <thead><tr><th>Domain</th><th>A (IPv4)</th><th>AAAA (IPv6)</th><th>NS</th><th>CNAME / MX</th><th>TXT</th></tr></thead>
            <tbody>
              {{range .TargetDNS}}
              <tr>
                <th scope="row" class="mono">{{.Domain}}</th>
                <td data-label="A"><div class="rec-stack">{{range .A}}<span class="rec-item">{{.}}</span>{{else}}<span class="stat-sub">-</span>{{end}}</div></td>
                <td data-label="AAAA"><div class="rec-stack">{{range .AAAA}}<span class="rec-item">{{.}}</span>{{else}}<span class="stat-sub">-</span>{{end}}</div></td>
                <td data-label="NS"><div class="rec-stack">{{range .NS}}<span class="rec-item">{{.}}</span>{{else}}<span class="stat-sub">-</span>{{end}}</div></td>
                <td data-label="CNAME/MX">
                  <div class="rec-stack">
                    {{if .CNAME}}<span class="rec-item">CNAME: {{.CNAME}}</span>{{end}}
                    {{range .MX}}<span class="rec-item">MX: {{.}}</span>{{end}}
                    {{if and (not .CNAME) (not .MX)}}<span class="stat-sub">-</span>{{end}}
                  </div>
                </td>
                <td data-label="TXT">
                  {{if .TXT}}
                    <details class="txt-details">
                      <summary>{{len .TXT}} TXT record(s)</summary>
                      <ul>{{range .TXT}}<li>{{.}}</li>{{end}}</ul>
                    </details>
                  {{else}}<span class="stat-sub">-</span>{{end}}
                </td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No DNS records resolved for target domain.</p>{{end}}
      </div>

      <div class="card">
        <div class="toolbar">
          <h2 style="margin:0">External / Third-Party Domain DNS Records <span class="count">{{len .ExternalDNS}}</span></h2>
          <input type="search" class="search-input" id="ext-dns-filter" placeholder="Filter external domain or IP..." aria-label="Filter external domain DNS records">
        </div>
        {{if .ExternalDNS}}
        <div tabindex="0" role="region" aria-label="External domain DNS records" class="table-wrapper responsive-table">
          <table id="ext-dns-table">
            <thead><tr><th>Domain</th><th>A (IPv4)</th><th>AAAA (IPv6)</th><th>NS</th><th>CNAME / MX</th><th>TXT</th></tr></thead>
            <tbody>
              {{range .ExternalDNS}}
              <tr>
                <th scope="row" class="mono">{{.Domain}}</th>
                <td data-label="A"><div class="rec-stack">{{range .A}}<span class="rec-item">{{.}}</span>{{else}}<span class="stat-sub">-</span>{{end}}</div></td>
                <td data-label="AAAA"><div class="rec-stack">{{range .AAAA}}<span class="rec-item">{{.}}</span>{{else}}<span class="stat-sub">-</span>{{end}}</div></td>
                <td data-label="NS"><div class="rec-stack">{{range .NS}}<span class="rec-item">{{.}}</span>{{else}}<span class="stat-sub">-</span>{{end}}</div></td>
                <td data-label="CNAME/MX">
                  <div class="rec-stack">
                    {{if .CNAME}}<span class="rec-item">CNAME: {{.CNAME}}</span>{{end}}
                    {{range .MX}}<span class="rec-item">MX: {{.}}</span>{{end}}
                    {{if and (not .CNAME) (not .MX)}}<span class="stat-sub">-</span>{{end}}
                  </div>
                </td>
                <td data-label="TXT">
                  {{if .TXT}}
                    <details class="txt-details">
                      <summary>{{len .TXT}} TXT record(s)</summary>
                      <ul>{{range .TXT}}<li>{{.}}</li>{{end}}</ul>
                    </details>
                  {{else}}<span class="stat-sub">-</span>{{end}}
                </td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No external third-party domains resolved.</p>{{end}}
      </div>

      <div class="card">
        <h2>IP &amp; ASN Enrichment <span class="count">{{if and .Data .Data.IPIntel}}{{len .Data.IPIntel}}{{else}}0{{end}}</span></h2>
        {{if and .Data .Data.IPIntel}}
        <div tabindex="0" role="region" aria-label="IP intelligence" class="table-wrapper responsive-table">
          <table>
            <thead><tr><th>IP Address</th><th>ASN</th><th>AS Name</th><th>Country</th><th>City</th></tr></thead>
            <tbody>
              {{range .Data.IPIntel}}
              <tr>
                <td class="mono" data-label="IP">{{.IP}}</td>
                <td class="mono" data-label="ASN">{{.ASN}}</td>
                <td data-label="AS Name">{{.ASName}}</td>
                <td data-label="Country">{{.Country}}</td>
                <td data-label="City">{{.City}}</td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No public IP enrichment data (offline mode or local target).</p>{{end}}
      </div>
    </div>

    <div role="tabpanel" id="panel-network" aria-labelledby="tab-network" hidden="until-found">
      <div class="card">
        <div class="toolbar">
          <h2 style="margin:0">HTTP Transactions <span class="count">{{if and .Data .Data.Requests}}{{len .Data.Requests}}{{else}}0{{end}}</span></h2>
          <input type="search" class="search-input" id="net-filter" placeholder="Filter URL, IP, status, or protocol..." aria-label="Filter network transactions">
        </div>
        <div class="sr-only" role="status" id="net-sort-status"></div>
        {{if and .Data .Data.Requests}}
        <div tabindex="0" role="region" aria-labelledby="net-cap" class="table-wrapper responsive-table">
          <table id="net-table">
            <caption id="net-cap">{{len .Data.Requests}} captured network requests</caption>
            <thead>
              <tr>
                <th scope="col" data-type="text"><button type="button" aria-description="Sortable">Method</button></th>
                <th scope="col" data-type="number"><button type="button" aria-description="Sortable">Status</button></th>
                <th scope="col" data-type="text"><button type="button" aria-description="Sortable">Protocol</button></th>
                <th scope="col" data-type="text"><button type="button" aria-description="Sortable">Remote IP</button></th>
                <th scope="col" data-type="number"><button type="button" aria-description="Sortable">Size</button></th>
                <th scope="col" data-type="number"><button type="button" aria-description="Sortable">Time</button></th>
                <th scope="col" data-type="text"><button type="button" aria-description="Sortable">URL</button></th>
              </tr>
            </thead>
            <tbody>
              {{range .Data.Requests}}
              <tr>
                <td class="mono" data-label="Method">{{.Method}}</td>
                <td class="mono" data-label="Status" data-value="{{.Status}}">{{.Status}}</td>
                <td class="mono" data-label="Protocol">{{.Protocol}}</td>
                <td class="mono" data-label="Remote IP">{{.RemoteIP}}</td>
                <td class="mono" data-label="Size" data-value="{{.TransferBytes}}">{{.TransferBytes}} B</td>
                <td class="mono" data-label="Time" data-value="{{if .Timing}}{{printf "%.1f" .Timing.TotalMs}}{{else}}0{{end}}">{{if .Timing}}{{printf "%.1f" .Timing.TotalMs}} ms{{else}}-{{end}}</td>
                <td class="mono" data-label="URL">{{.URL}}</td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No network transactions recorded.</p>{{end}}
      </div>
    </div>

    <div role="tabpanel" id="panel-security" aria-labelledby="tab-security" hidden="until-found">
      <div class="two-col">
        <div class="card">
          <h2>Security Headers</h2>
          {{if and .Data .Data.SecurityHeaders}}
            <p><strong>Grade:</strong> <span class="badge {{if or (eq .Data.SecurityHeaders.Grade "A+") (eq .Data.SecurityHeaders.Grade "A")}}badge-clean{{else if or (eq .Data.SecurityHeaders.Grade "B") (eq .Data.SecurityHeaders.Grade "C")}}badge-suspicious{{else}}badge-malicious{{end}}">{{.Data.SecurityHeaders.Grade}} ({{.Data.SecurityHeaders.Score}}/100)</span></p>
            <p><strong>Missing Headers:</strong></p>
            <div class="pill-list">
              {{range .Data.SecurityHeaders.Missing}}<span class="pill">{{.}}</span>{{else}}<span class="stat-sub">All recommended headers present</span>{{end}}
            </div>
          {{else}}<p class="stat-sub">No security header data available.</p>{{end}}
        </div>

        <div class="card">
          <h2>TLS Certificate</h2>
          {{if and .Data .Data.TLS}}
          <table>
            <tr><th>Protocol</th><td class="mono">{{.Data.TLS.Protocol}} ({{.Data.TLS.CipherSuite}})</td></tr>
            <tr><th>Subject</th><td class="mono">{{.Data.TLS.Subject}}</td></tr>
            <tr><th>Issuer</th><td class="mono">{{.Data.TLS.Issuer}}</td></tr>
            <tr><th>SHA256</th><td class="mono">{{.Data.TLS.SHA256Fingerprint}}</td></tr>
            <tr><th>Verified</th><td>{{if .Data.TLS.Verified}}<span class="badge badge-clean">Verified</span>{{else}}<span class="badge badge-suspicious">Unverified ({{.Data.TLS.VerifyError}})</span>{{end}}</td></tr>
          </table>
          {{else}}<p class="stat-sub">No TLS handshake recorded (plain HTTP target).</p>{{end}}
        </div>
      </div>

      <div class="card">
        <h2>Cookies <span class="count">{{if .Data}}{{len .Data.Cookies}}{{else}}0{{end}}</span></h2>
        {{if and .Data .Data.Cookies}}
        <div tabindex="0" role="region" aria-label="Cookies" class="table-wrapper responsive-table">
          <table>
            <thead><tr><th>Name</th><th>Domain</th><th>Path</th><th>HttpOnly</th><th>Secure</th><th>SameSite</th></tr></thead>
            <tbody>
              {{range .Data.Cookies}}
              <tr>
                <td class="mono" data-label="Name">{{.Name}}</td>
                <td class="mono" data-label="Domain">{{.Domain}}</td>
                <td class="mono" data-label="Path">{{.Path}}</td>
                <td data-label="HttpOnly">{{.HTTPOnly}}</td>
                <td data-label="Secure">{{.Secure}}</td>
                <td data-label="SameSite">{{.SameSite}}</td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No cookies set.</p>{{end}}
      </div>
    </div>

    <div role="tabpanel" id="panel-js" aria-labelledby="tab-js" hidden="until-found">
      <div class="card">
        <div class="toolbar">
          <h2 style="margin:0">Custom window.* Globals <span class="count">{{if .Data}}{{len .Data.Globals}}{{else}}0{{end}}</span></h2>
          <input type="search" class="search-input" id="js-filter" placeholder="Filter global name or value..." aria-label="Filter JavaScript globals">
        </div>
        {{if and .Data .Data.Globals}}
        <div tabindex="0" role="region" aria-label="Custom window globals" class="table-wrapper responsive-table">
          <table id="js-table">
            <thead><tr><th>Name</th><th>Type</th><th>Value Preview</th></tr></thead>
            <tbody>
              {{range .Data.Globals}}
              <tr>
                <td class="mono" data-label="Name">{{.Name}}</td>
                <td class="mono" data-label="Type">{{.Type}}</td>
                <td class="mono" data-label="Value">{{.Value}}</td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No custom window globals detected.</p>{{end}}
      </div>

      <div class="card">
        <h2>Console &amp; Exceptions <span class="count">{{if .Data}}{{len .Data.Console}}{{else}}0{{end}}</span></h2>
        {{if and .Data .Data.Console}}
        <div tabindex="0" role="region" aria-label="Console logs" class="table-wrapper responsive-table">
          <table>
            <thead><tr><th>Type</th><th>Message</th><th>Source</th></tr></thead>
            <tbody>
              {{range .Data.Console}}
              <tr>
                <td class="mono" data-label="Type">{{.Type}}</td>
                <td class="mono" data-label="Message">{{.Text}}</td>
                <td class="mono" data-label="Source">{{.URL}}{{if .Line}}:{{.Line}}{{end}}</td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}<p class="stat-sub">No console events captured.</p>{{end}}
      </div>
    </div>
  </div>
</div>

<dialog id="shot-dialog" closedby="any" aria-labelledby="shot-dialog-title">
  <div class="dialog-head">
    <h1 id="shot-dialog-title">Full-Page Screenshot — {{.Page.Domain}}</h1>
    <form method="dialog">
      <button type="submit" class="btn" autofocus>Close</button>
    </form>
  </div>
  <div class="dialog-body">
    <img src="screenshot.png" alt="Full-resolution screenshot of {{.Page.Domain}}">
  </div>
</dialog>

<script>
(() => {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const toggleBtn = document.getElementById('theme-toggle');
  const mq = window.matchMedia('(prefers-color-scheme: dark)');

  function currentScheme() {
    if (meta.content === 'light' || meta.content === 'dark') return meta.content;
    return mq.matches ? 'dark' : 'light';
  }

  function updateToggleLabel() {
    const cur = currentScheme();
    document.getElementById('theme-label').textContent = cur === 'dark' ? 'Light Mode' : 'Dark Mode';
  }

  toggleBtn.addEventListener('click', () => {
    const sys = mq.matches ? 'dark' : 'light';
    const target = currentScheme() === 'dark' ? 'light' : 'dark';
    try {
      if (target === sys) {
        localStorage.removeItem('color-scheme');
        meta.content = 'light dark';
      } else {
        localStorage.setItem('color-scheme', target);
        meta.content = target;
      }
    } catch (_) {
      meta.content = target;
    }
    updateToggleLabel();
  });
  mq.addEventListener('change', updateToggleLabel);
  updateToggleLabel();

  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const panels = [...document.querySelectorAll('[role="tabpanel"]')];

  function selectTab(tab, focusTab = false) {
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
    }
    for (const p of panels) {
      const active = p.getAttribute('aria-labelledby') === tab.id;
      if (active) {
        p.removeAttribute('hidden');
        p.tabIndex = 0;
      } else {
        p.setAttribute('hidden', 'until-found');
        p.removeAttribute('tabindex');
      }
    }
    tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    if (focusTab) tab.focus();
  }

  for (const tab of tabs) {
    tab.addEventListener('click', () => selectTab(tab));
    tab.addEventListener('keydown', (e) => {
      const idx = tabs.indexOf(tab);
      let next = -1;
      if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = tabs.length - 1;
      if (next >= 0) {
        e.preventDefault();
        selectTab(tabs[next], true);
      }
    });
  }

  for (const p of panels) {
    p.addEventListener('beforematch', () => {
      const owner = document.getElementById(p.getAttribute('aria-labelledby'));
      if (owner) selectTab(owner);
    });
  }

  const netTable = document.getElementById('net-table');
  if (netTable) {
    const tbody = netTable.tBodies[0];
    const statusEl = document.getElementById('net-sort-status');
    const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

    for (const btn of netTable.tHead.querySelectorAll('th button')) {
      btn.addEventListener('click', () => {
        const th = btn.closest('th');
        const dir = th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
        for (const h of netTable.tHead.rows[0].cells) h.removeAttribute('aria-sort');
        th.setAttribute('aria-sort', dir);

        const idx = th.cellIndex;
        const type = th.dataset.type;
        const factor = dir === 'ascending' ? 1 : -1;
        const val = (row) => row.cells[idx].dataset.value ?? row.cells[idx].textContent.trim();

        const rows = [...tbody.rows].sort((a, b) =>
          factor * (type === 'number' ? Number(val(a)) - Number(val(b)) : collator.compare(val(a), val(b)))
        );

        for (const row of rows) {
          if (typeof tbody.moveBefore === 'function') tbody.moveBefore(row, null);
          else tbody.appendChild(row);
        }
        statusEl.textContent = 'Sorted by ' + btn.textContent.trim() + ', ' + dir;
      });
    }
  }

  function bindFilter(inputId, tableId) {
    const input = document.getElementById(inputId);
    const tbl = document.getElementById(tableId);
    if (!input || !tbl) return;
    input.addEventListener('input', () => {
      const q = input.value.trim().toLowerCase();
      for (const row of tbl.tBodies[0].rows) {
        row.hidden = q !== '' && !row.textContent.toLowerCase().includes(q);
      }
    });
  }
  bindFilter('net-filter', 'net-table');
  bindFilter('js-filter', 'js-table');
  bindFilter('sub-filter', 'sub-table');
  bindFilter('ext-dns-filter', 'ext-dns-table');

  for (const btn of document.querySelectorAll('.copy-btn')) {
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy || '');
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = prev; }, 1200);
      } catch (_) {}
    });
  }

  const shotDialog = document.getElementById('shot-dialog');
  const openShot = document.getElementById('open-shot');
  if (shotDialog && openShot) {
    openShot.addEventListener('click', () => shotDialog.showModal());
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const outside = (e) => {
        const r = shotDialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOutside = false;
      shotDialog.addEventListener('pointerdown', (e) => { pressedOutside = outside(e); });
      shotDialog.addEventListener('pointerup', (e) => { if (pressedOutside && outside(e)) shotDialog.close(); });
    }
  }
})();
</script>
</body>
</html>
`))

// WriteHTMLReport renders a self-contained offline report.html in artifactDir.
func WriteHTMLReport(report *models.ForensicReport, artifactDir string) (string, error) {
	htmlPath := filepath.Join(artifactDir, "report.html")
	f, err := os.Create(htmlPath)
	if err != nil {
		return "", fmt.Errorf("create report.html: %w", err)
	}
	defer func() { _ = f.Close() }()

	view := buildHTMLReportView(report)
	if err := reportHTMLTemplate.Execute(f, view); err != nil {
		return "", fmt.Errorf("render report.html: %w", err)
	}
	return htmlPath, nil
}
