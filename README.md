# Fennec

A lightweight, single-binary forensic browser written in Go. Fennec spins up an isolated headless Chromium context, executes client-side JavaScript, intercepts network traffic, enriches infrastructure and domain intel, and generates offline JSON, HAR, and HTML reports.

## Features

- **Network and DOM Capture**: Logs HTTP/1.1, H2, and H3 transactions, redirect chains, per-request timings, transfer vs. uncompressed byte sizes, rendered post-JS DOM (`dom.html`), full-page screenshots (`screenshot.png`), and HAR 1.2 archives (`har.json`).
- **Infrastructure, Domain, and Subdomain Intel**: Resolves `A`, `AAAA`, `NS`, `CNAME`, `MX`, and `TXT` records, enriches public IPs with ASN and GeoIP metadata, fetches domain age and registrar details via RDAP/WHOIS, and discovers subdomains passively from multiple sources.
- **TLS and Security Analysis**: Inspects leaf TLS certificates (issuer, subject, validity, SANs, SHA-256 fingerprint, chain verification), grades HTTP security headers (`A+` to `F`), and extracts browser cookies with security flags.
- **JS and Tech Profiling**: Captures console logs and uncaught exceptions, diffs non-standard `window.*` globals, extracts outbound links and forms, and fingerprints web technologies.
- **Verdict Engine and Offline HTML Report**: Scores phishing, gambling, and insecure form/TLS indicators (with optional VirusTotal lookup) and renders a self-contained `report.html` dashboard.

## Installation

### Quick Install (Linux / macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/ryhnmhrdka/fennec/main/install.sh | bash
```

Force building from source:

```bash
curl -fsSL https://raw.githubusercontent.com/ryhnmhrdka/fennec/main/install.sh | bash -s -- --from-source
```

### Install with Go

```bash
go install github.com/ryhnmhrdka/fennec/cmd/fennec@latest
```

### Build from Local Source

```bash
git clone https://github.com/ryhnmhrdka/fennec.git
cd fennec
go build -o fennec ./cmd/fennec
```

## Usage

### Single URL Scan

```bash
fennec scan https://example.com
```

Common flags:

- `-o, --output <dir>`: Save artifacts to a custom directory
- `-t, --timeout <duration>`: Maximum scan duration (default `30s`)
- `--proxy <url>`: Route browser traffic through an HTTP or SOCKS5 proxy
- `--browser-path <path>`: Use a specific Chrome/Chromium binary
- `--user-agent <string>`: Override the browser User-Agent
- `--vt-key <key>`: VirusTotal API key (or set `FENNEC_VT_API_KEY`)
- `--offline`: Disable external GeoIP, ASN, RDAP/WHOIS, subdomain, and VirusTotal lookups
- `--json`: Print the forensic report JSON to stdout

### Concurrent Batch Scan

Scan a list of URLs from a file (or `-` for stdin):

```bash
fennec batch urls.txt -c 4
```

### API Server and Local Report Viewer

Start the HTTP API and static report viewer:

```bash
fennec serve --addr 127.0.0.1:8080 --reports-dir ./reports
```

Endpoints:

- `POST /api/v1/scan` with `{"url": "https://example.com"}`
- `GET /reports/` to browse generated `report.html` and artifacts
- `GET /healthz` for health checks

## Output Artifacts

Each scan writes its artifacts to `./reports/scan_<timestamp>/`:

- `report.json`: Full structured forensic report
- `report.html`: Self-contained offline HTML dashboard
- `screenshot.png`: Full-page rendered screenshot
- `dom.html`: Final post-JavaScript HTML
- `har.json`: Standard HTTP Archive (HAR 1.2)

## Development and Testing

```bash
go test -race -v ./...
```

