<div align="center">

# ⚡ ReconX

### Attack Surface Management & Reconnaissance Platform

![Python](https://img.shields.io/badge/Python-3.12+-blue?style=flat-square&logo=python)
![PySide6](https://img.shields.io/badge/GUI-PySide6-green?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)

*A professional, async-powered recon platform with a modern dark-mode GUI and full CLI support.*

</div>

---

## 🚀 Features

| Category | Features |
|---|---|
| **Subdomain Enum** | crt.sh, AlienVault OTX, RapidDNS, URLScan, Anubis, ThreatCrowd |
| **DNS Intel** | A, AAAA, CNAME, MX, TXT, NS, SOA records |
| **HTTP** | Live detection, status codes, titles, headers, response times |
| **SSL/TLS** | CN, SAN, issuer, expiry, TLS version, weakness detection |
| **Technology** | WordPress, Laravel, Django, React, Angular, Vue, Next.js, Shopify, Wix |
| **CDN** | Cloudflare, Akamai, Fastly, CloudFront, Imperva, Azure CDN |
| **WAF** | Cloudflare, AWS WAF, ModSecurity, Wordfence, Sucuri, Imperva |
| **Security Headers** | HSTS, CSP, X-Frame, XCTO, Referrer, Permissions → Scored /100 |
| **Port Scanning** | Async TCP connect — 35 common ports or custom list |
| **Takeover** | GitHub Pages, Heroku, S3, Fastly, Shopify, Zendesk, Netlify + more |
| **WHOIS / ASN** | Registrar, creation/expiry dates, ASN, org, country |
| **JS Extraction** | API endpoints, paths, tokens from inline JS + external JS files |
| **Favicon Hash** | MurmurHash3 for Shodan correlation |
| **Screenshots** | Playwright-powered full viewport captures |
| **Export** | JSON, CSV, HTML (dark-mode report) |

---

## 📸 GUI Overview

```
┌─────────────────────────────────────────────────────────────────┐
│  ⚡ ReconX  │  Dashboard  │  Scan  │  Results  │  Reports  │ ⚙ │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   [248]          [187]         [342]         [3]                │
│  Subdomains     Live Hosts   Open Ports   SSL Issues            │
│                                                                  │
│   ┌──────────────────────────────┬────────────────────────┐     │
│   │ Subdomain │ Status │ Title  │ Detail Pane             │     │
│   │ sub1...   │  200   │ Home  │ IPs, SSL, Tech, Score   │     │
│   │ sub2...   │  301   │ Redir │ JS endpoints, Ports     │     │
│   └──────────────────────────────┴────────────────────────┘     │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📦 Installation

```bash
git clone https://github.com/yourusername/reconx.git
cd reconx
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Optional: Screenshots
playwright install chromium
```

---

## 🔧 Usage

### GUI
```bash
python main.py
```

### CLI
```bash
# Basic scan
python main.py scan example.com

# Full scan with screenshots
python main.py scan example.com --screenshots --threads 100

# Only specific sources
python main.py scan example.com --sources crtsh,alienvault,urlscan

# Export formats
python main.py scan example.com --format json
python main.py scan example.com --format html

# View saved report
python main.py view exports/reconx_example_com_20240601.json
```

---

## 🏗️ Architecture

```
ReconX/
├── main.py              ← Entry point (GUI or CLI)
├── cli.py               ← Rich CLI interface
├── core/
│   ├── scanner.py       ← Async scan orchestrator
│   ├── engine.py        ← Data models (SubdomainResult, ScanSession)
│   ├── worker.py        ← Thread pool & rate limiter
│   ├── scheduler.py     ← Export manager (JSON/CSV/HTML)
│   ├── config.py        ← All signatures & configuration
│   └── logger.py        ← Structured colored logging
├── modules/             ← 14 independent scan modules
│   ├── subdomains.py    ← Passive enum (6 sources)
│   ├── dnsintel.py      ← DNS resolution
│   ├── httpintel.py     ← Live probing + fingerprinting
│   ├── sslintel.py      ← SSL/TLS analysis
│   ├── technologies.py  ← Tech detection
│   ├── cdn.py           ← CDN detection
│   ├── waf.py           ← WAF detection
│   ├── headers.py       ← Security headers audit
│   ├── ports.py         ← Async port scanner
│   ├── takeover.py      ← Subdomain takeover check
│   ├── whois.py         ← WHOIS lookup
│   ├── asn.py           ← ASN lookup
│   ├── javascript.py    ← JS endpoint extraction
│   ├── favicon.py       ← Favicon hashing
│   └── screenshots.py   ← Playwright screenshots
└── gui/                 ← PySide6 GUI (5 pages)
    ├── app.py           ← Main window + dark theme
    ├── dashboard.py     ← Stats dashboard
    ├── scan_page.py     ← Scan configuration + progress
    ├── results_page.py  ← Results table + detail pane
    ├── reports_page.py  ← Export + saved reports
    └── settings_page.py ← App settings
```

---

## 🧪 Tests

```bash
pip install pytest pytest-asyncio
pytest tests/ -v
```

---

## 📄 License

MIT — See [LICENSE](LICENSE)

---

## ⚠️ Disclaimer

ReconX is intended for **authorized security testing and research only**. Only scan domains you own or have explicit permission to test.
