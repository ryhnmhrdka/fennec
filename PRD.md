# Product Requirements Document (PRD): Fennec

**Document Status:** Draft / v1.0  
**Product Name:** Fennec  
**Codename:** The Lightweight Forensic Browser  
**Author:** Product Design & Engineering Team  

---

## 1. The Vision (The "WHOA" Factor)

Imagine this: You’re investigating a suspicious phishing domain or a sketchy gambling site. You drop a single, lightweight binary into your terminal. You type `fennec scan orbit4dmax.com` or `fennec scan https://orbit4dmax.com/any-path`. 

In a seconds, your terminal lights up. Fennec doesn't just "curl" the page; it spins up an isolated, headless browser environment, executes the heavy JavaScript, intercepts 147 network requests across 15 different IPs, extracts 78 hidden JavaScript global variables, maps the entire IPv4/IPv6 ASN routing, and dumps a stunning, urlscan.io-grade forensic report. 

**And it did all this using less than 300MB of RAM.**

That is the **"WHOA"** moment of Project Fennec. We are not just building a web scraper. We are building a **hyper-fast, single-binary forensic engine** that democratizes the power of enterprise-grade URL scanners like urlscan.io, giving security researchers, bug bounty hunters, and sysadmins a private, offline, and blazing-fast alternative.

---

## 2. The Problem Statement

Current URL analysis tools force a painful compromise:
1. **SaaS Tools (like urlscan.io, VirusTotal):** Incredible depth, but they are slow, rate-limited, cost money at scale, and expose your investigation targets to third-party servers (bad for OpSec).
2. **DIY Scripts (Python/Node.js + Selenium/Puppeteer):** Free and private, but bloated, slow, memory-hungry, and a nightmare to deploy (dependency hell).

**The Gap:** There is no standalone, open-source, high-performance tool that delivers enterprise-grade web forensics (deep JS execution, network interception, TLS inspection) in a lightweight, easily deployable package.

---

## 3. Target Personas & Their "Aha!" Moments

### Persona A: The Threat Hunter (Security Analyst)
* **Goal:** Extract Indicators of Compromise (IOCs) safely.
* **The "Aha!" Moment:** Fennec automatically extracts SHA256 hashes of every downloaded script, maps the redirect chains, and flags the exact Cloudflare IP serving the payload—without the analyst ever exposing their real IP or browser to the malware.

### Persona B: The Bug Bounty Hunter
* **Goal:** Find hidden API endpoints and JS secrets.
* **The "Aha!" Moment:** Fennec’s `window.*` variable extractor dumps 78 custom JS variables, revealing a forgotten `api_endpoint` variable and an exposed staging URL that wasn't visible in the raw HTML.

### Persona C: The DevOps / SRE Engineer
* **Goal:** Debug CDN routing and TLS issues.
* **The "Aha!" Moment:** Fennec visualizes the exact H2/H3 protocol downgrade, shows the TLS certificate chain, and maps the Fastly vs. Cloudflare edge nodes in a clean, readable JSON format.

---

## 4. Core Features (The "Deep Dive")

To achieve 1:1 parity with urlscan.io, Fennec is divided into five core "Engines".

### Engine 1: The Omniscient Eye (Network & DOM Capture)
* **Full HTTP Transaction Logging:** Capture Method, Protocol (HTTP/1.1, H2, H3), Status Codes, and exact byte sizes (Transfer vs. Uncompressed).
* **Timing Telemetry:** Measure DNS Lookup, TCP Connect, TLS Handshake, TTFB (Time to First Byte), and Total Latency for *every single request*.
* **Rendered DOM Extraction:** Capture the final HTML state *after* all JS frameworks (React, Vue, jQuery) have manipulated the DOM.
* **High-Fidelity Screenshots:** Full-page, viewport-aware screenshots of the final rendered state.

### Engine 2: The Cartographer (Infrastructure & Geo-Mapping)
* **Deep IP Resolution:** Capture both IPv4 and IPv6 addresses for every request.
* **ASN & GeoIP Enrichment:** Map IPs to their Autonomous System Numbers (e.g., AS13335 CLOUDFLARENET) and geographic locations (Country/City).
* **DNS Tree Mapping:** Resolve and log A, AAAA, CNAME, MX, and TXT records for the primary domain and all third-party trackers.

### Engine 3: The Cryptographer (TLS & Security Headers)
* **Certificate Autopsy:** Extract Issuer, Validity Dates, Subject Alternative Names (SANs), and SHA256 fingerprints.
* **Security Header Grading:** Analyze CSP, HSTS, X-Frame-Options, and X-XSS-Protection.
* **Cookie Forensics:** Dump all cookies with their exact flags (HttpOnly, Secure, SameSite) and expiration dates.

### Engine 4: The Profiler (Telemetry & Fingerprinting)
* **Tech Stack Detection:** Identify CMS, CDNs, JS frameworks, and UI libraries (Wappalyzer-style signature matching).
* **JS Global Extraction:** Safely evaluate and list all non-standard variables attached to the `window` object.
* **Console & Error Capture:** Intercept `console.log`, `console.warn`, and network errors (e.g., 404s, 401s) to understand broken site logic.
* **Outbound Link Extraction:** Map all external links and form actions.

### Engine 5: The Verdict Engine (Threat Intelligence)
* **Heuristic Phishing Detection:** Analyze page titles, keywords, and visual similarity to detect brand impersonation (e.g., "Generic Gambling", "Microsoft Login").
* **Safe Browsing Integration:** Optional hooks into Google Safe Browsing or VirusTotal APIs for reputation scoring.

---

## 5. User Experience (UX) & Developer Experience (DX)

### The CLI Experience (Human-Centric Design)
We don't want a boring, silent terminal. We want a **cinematic CLI experience**.

```bash
$ fennec scan https://orbit4dmax.com --deep

🦊 Fennec | github.com/ryhnmhrdka/fennec
Target: https://orbit4dmax.com/example-path
--------------------------------------------------
[⠋] Launching isolated browser context...
[⠙] Intercepting network traffic... (147 requests captured)
[⠹] Resolving infrastructure... (15 IPs across 5 countries)
[⠸] Extracting JS telemetry... (78 globals found)
[⠼] Analyzing TLS certificates...

✅ Scan Complete in 4.2s!

📊 Summary:
   • Requests: 147 (99% HTTPS, 29% IPv6)
   • Domains:  13 | IPs: 15 | Countries: 5
   • Tech:     Bootstrap, jQuery, Cloudflare, Facebook Pixel
   • Verdict:  ⚠️ Potentially Malicious (Gambling)

📂 Artifacts saved to: ./reports/scan_1701234567/
   ├── report.json    (Full forensic data)
   ├── screenshot.png (Full-page render)
   └── har.json       (Standard HTTP Archive)
```

### The "Super Light, Super Fast" Mandate (Non-Functional Requirements)
1. **Single Binary:** Must compile to a single, statically linked executable. No runtime dependencies (no Python, no Node).
2. **Memory Efficiency:** A single scan instance must not exceed 500MB of RAM.
3. **Concurrency:** Must support worker pools to scan 50+ URLs concurrently without crashing the host machine.
4. **Zero-Config:** Must auto-download and manage its own Headless Chromium binary on first run.

---

## 6. Roadmap & Phasing

* **Phase 1: The Skeleton (MVP)** 
  * Basic CDP connection, DOM extraction, Screenshot, basic JSON output. *(We are here)*
* **Phase 2: The Network Interceptor** 
  * Full HAR capture, H2/H3 protocol detection, timing metrics, redirect chains.
* **Phase 3: The Intel Enricher** 
  * GeoIP, ASN, DNS resolution, TLS certificate parsing.
* **Phase 4: The Brain** 
  * JS `window.*` extraction, Tech stack fingerprinting, Console log capture.
* **Phase 5: The Polish** 
  * Beautiful local HTML report viewer, concurrent worker pools, API server mode.

---

## 7. Success Metrics (How we know we won)

1. **Speed:** Average scan time for a standard webpage is **< 6 seconds**.
2. **Parity:** Fennec captures **95%+ of the data points** that urlscan.io captures on the same URL.
3. **Adoption:** Reaches 1,000+ GitHub stars within 3 months of release due to the "single binary" DX appeal.
4. **Stability:** Zero memory leaks during a 1,000-URL continuous scan marathon.

---

### Designer's Note to the Engineering Team:
*"Guys, the magic of Fennec isn't just in the data we collect; it's in how effortlessly we collect it. urlscan.io is a massive SaaS platform with huge infrastructure. We are going to beat them on pure elegance, speed, and privacy. Let's make the Go code as clean and aggressive as a Fennec fox hunting in the desert. Let's build this."*
