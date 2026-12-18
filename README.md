<div align="center">

# 🐕 DogCrawler v3.0

### Modern Tree-Based Runtime JavaScript Web Crawler & Recon Engine

**Fast, headless Chromium (CDP) web crawler for JavaScript SPAs, Tor `.onion` hidden services, API discovery, recursive fuzzing, and interactive HTML tree reporting.**

[![Version](https://img.shields.io/badge/Version-3.0-00d4ff?style=for-the-badge)](https://github.com/Prekarshamaxx123/dog-crawler)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Engine](https://img.shields.io/badge/Engine-Native%20Chromium%20CDP-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromedevtools.github.io/devtools-protocol/)
[![Tor](https://img.shields.io/badge/Tor-.onion%20Supported-7D4698?style=for-the-badge&logo=torbrowser&logoColor=white)](https://www.torproject.org/)
[![Platform](https://img.shields.io/badge/OS-Kali%20%7C%20Linux%20%7C%20Windows-success?style=for-the-badge)](https://github.com/Prekarshamaxx123/dog-crawler)
[![GitHub Stars](https://img.shields.io/github/stars/Prekarshamaxx123/dog-crawler?style=for-the-badge&color=yellow)](https://github.com/Prekarshamaxx123/dog-crawler/stargazers)
[![GitHub Issues](https://img.shields.io/github/issues/Prekarshamaxx123/dog-crawler?style=for-the-badge&color=red)](https://github.com/Prekarshamaxx123/dog-crawler/issues)

[Features](#-key-features) • [Installation](#-installation) • [Usage Examples](#-usage-examples) • [CLI Flags](#-cli-flags-reference) • [Output Files](#-output-files) • [Architecture](#-how-it-works-5-phase-tree-architecture) • [Support](#-contact--support)

</div>

---

## 🚀 Overview

**DogCrawler v3.0** is a next-generation, open-source **Python web crawler and reconnaissance tool** built for modern **2026/2027 JavaScript websites, SPAs (React, Next.js, Vue, Nuxt, Angular, SvelteKit), REST/GraphQL APIs, and Tor `.onion` hidden services**.

Unlike traditional HTML-only scrapers, DogCrawler drives **Google Chrome / Chromium directly via the Chrome DevTools Protocol (CDP)** over async WebSockets — **with zero Node.js or Playwright driver overhead**. It maps websites **level-by-level like a tree**, capturing every real-time network request, dynamic asset, hidden route, form field, WebSocket endpoint, and parameter automatically.

> **Why DogCrawler?**
> - Zero Node.js dependency — lightweight native Chromium CDP engine
> - Works with **or without** wordlists
> - Real generic JS/CSS/JSON route extraction (no hardcoded `api`/`admin` word guessing)
> - Built-in **Cloudflare / HTTP 429 rate-limit recovery**, `/cdn-cgi/` noise filter, and Chromium error-page protection
> - Real-time terminal dashboard with bottom progress bar & interactive dark-mode **`tree.html`** report

---

## ✨ Key Features

### 🕸️ 5-Phase Tree-Based Runtime Crawling
- **Phase 1 — Smart Discovery & Optional Passive OSINT (`--passive`)**: Probes `robots.txt` (`Allow`, `Disallow`, `Sitemap`), recursive sitemaps (`sitemap.xml`, `sitemap_index.xml`, `wp-sitemap.xml`), `security.txt`, `manifest.json`, `humans.txt`, `crossdomain.xml`, **RSS/Atom feeds** (`/feed`, `/rss.xml`, `/atom.xml`), and **OpenAPI/Swagger specs** (`/openapi.json`, `/swagger.json`, `/v2/api-docs`, `/v3/api-docs`). With `--passive`, also queries **crt.sh** (Certificate Transparency subdomains) and **Wayback Machine CDX** archives.
- **Phase 2 — Native Headless Chromium CDP Engine**: Executes JavaScript in real time to capture XHR/fetch calls, scripts, images, fonts, CSS, PDFs, redirects, and dynamically mounted routes.
- **Phase 2.5 — Enhanced Sequential Pattern Enumeration**: Auto-detects numeric (`?id=1,2,3`, zero-padded `01,02`, `/posts/10,11`) and alphabetic (`?tab=a,b`) URL patterns, verifies responses with **dual-probe soft-404 similarity checks** (status + normalized SHA-1 body hash + `<title>` + byte tolerance), and continues past missing items (`--seq-gap`, default `5`).
- **Phase 3 — Recursive Wordlist Fuzzing (`-w`)**: Fuzzes every discovered directory (including parent folders of assets!) recursively (`--fuzz-depth`) with **24 built-in backup/config/server extensions**, custom extension wordlists (`-e extensions.txt`), and status filters (`--mc`/`--fc`).
- **Phase 3.5 — 2nd-Pass Chromium Feedback Loop**: Feeds newly discovered HTML pages from Phase 2.5 and Phase 3 back into headless Chromium to execute their JavaScript and crawl their subtrees (`--no-second-pass` to disable).

### 🔍 Deep Modern Web Extraction
- **Asset Ancestor Folder Walking**: For `/assets/vendor/js/layout-helpers.js`, automatically walks `/assets/`, `/assets/vendor/`, and `/assets/vendor/js/` in exact tree depth order to discover directory listings and sibling files.
- **CSS & Inline Style Extraction**: Parses `url(...)` and `@import` inside `<style>` tags, inline `style="..."` attributes, and external `.css` stylesheets.
- **JSON API Response URL Extraction**: Recursively extracts real URLs, WebSocket endpoints, and root-relative paths from runtime JSON responses (`<= 2 MB`).
- **Framework Hydration & JS Bundles (`<= 5 MB`)**: Extracts routes from `<script id="__NEXT_DATA__">`, `window.__NUXT__`, `window.__INITIAL_STATE__`, dynamic `import("./...")`/`require("./...")`, relative paths (`./`, `../`), hash routes (`#/...`, `#!/...`), and **`.js.map` source maps**.
- **Open Shadow DOM, Comments & Forms**: Recursively scans Open Shadow DOM (`el.shadowRoot`), HTML comments, `<meta http-equiv="refresh">`, `og:url`/`og:image`, `<base href>`, `onclick`, `formaction`, and saves all `<form>` structures to `forms.txt`.
- **Safe Click-to-Discover & Auto-Scroll**: Triggers lazy-loaded content via scrolling and safely clicks non-destructive UI controls (`[role="tab"]`, `details > summary`, `[aria-expanded="false"]`) while strictly skipping logout/delete/submit/buy controls.
- **WebSockets & HTTP Methods**: Captures `ws://`/`wss://` endpoints (`websockets.txt`), HTTP methods (`GET`/`POST`/`PUT`), and POST/JSON body **parameter key names** (`urls_meta.jsonl`).

### 🧅 Tor `.onion`, Stealth & Reliability
- **Complete Tor `.onion` Support (`--tor`, `--tor-port`)**: Auto-detects Tor SOCKS5 (`9050` daemon / `9150` Tor Browser), defaults bare `.onion` targets to `http://`, uses remote-DNS **`socks5h://`** for HTTP phases, and sets Chromium **`--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1`** to prevent DNS leaks.
- **Speed Profiles (`--speed`)**: Choose `stealth`, `slow`, `normal`, `fast`, or `turbo` (or override individual flags `-c`, `--fuzz-concurrency`, `--delay`, `--wait`).
- **WAF / HTTP 429 Hardening**: Gentle Phase 1 pacing, immediate Phase 1 bailout on `429`, homepage cooldown retry respecting `Retry-After`, `/cdn-cgi/` noise exclusion, Chromium real-version User-Agent syncing, and `chrome-error://` (Dinosaur Game) filtering.
- **SSL Bypass**: Handles self-signed / expired certificates cleanly in both `httpx` and Chromium.
- **Batch Crawling (`-l targets.txt`)**: Crawl multiple websites in one run; each target gets its own `<domain>/` output directory.
- **Checkpoint / Resume (`--resume`)**: Press `Ctrl+C` safely anytime — progress and partial outputs are flushed in real time and resumable.
- **Owner Integrity Lock**: Built-in SHA-256 multi-module integrity check bound to the official author (`Prekarshamaxx123`).

### 🎨 Real-Time Terminal UI & Visual Reports
- **Live Bottom Progress Bar**: Shows active phase, current URL, `%` progress, elapsed time, and real-time counters (`INTERNAL`, `EXTERNAL`, `OTHER`, `PARAMETER`, `SUBDOMAIN`, `FOLDERS`, `SECRETS`).
- **Interactive `tree.html` Report**: Dark-mode, collapsible website tree with live search, category filter pills, HTTP status badges, content-type, byte size, HTTP method badges, POST body keys, forms, WebSockets, and secrets sections.
- **Structured `report.json`**: Ready for automation and downstream tooling.

---

## 🏗️ How It Works (5-Phase Tree Architecture)

```mermaid
flowchart LR
    A["Target URL / -l targets.txt"] --> B["Phase 1: Discovery\nrobots.txt, sitemaps, feeds,\nOpenAPI, optional --passive"]
    B --> C["Phase 2: Chromium CDP\nTree Crawl (JS, Shadow DOM,\nCSS, JSON, Source Maps, Forms)"]
    C --> D["Phase 2.5: Sequence Enum\nid=1,2,3 / tab=a,b / /posts/1,2\n(Gap tolerance + soft-404 check)"]
    D --> E["Phase 3: Recursive Fuzz (-w)\n24 default exts / -e file\nDual-probe soft-404 filter"]
    E --> F["Phase 3.5: 2nd-Pass Crawl\nRender newly found HTML pages"]
    F --> G["Real-Time Output Folder\n*.txt, urls_meta.jsonl,\ntree.html, report.json"]
```

---

## 📦 Installation

### Quick One-Step Install (Recommended)

```bash
git clone https://github.com/Prekarshamaxx123/dog-crawler.git
cd dog-crawler
python3 install.py
```

`install.py` automatically:
1. Installs required Python packages (`aiohttp`, `httpx`, `rich`, `tldextract`, plus optional `socksio` for Tor/SOCKS5h).
2. Detects or installs **Chromium** (no Node.js or Playwright needed!).
3. Registers the global **`dogcrawler`** command in your shell `PATH` (`~/.local/bin/dogcrawler` or `/usr/local/bin/dogcrawler` on Linux/Kali/macOS; `dogcrawler.cmd` on Windows).

### Manual Install

```bash
git clone https://github.com/Prekarshamaxx123/dog-crawler.git
cd dog-crawler
pip install -r requirements.txt
python3 dogcrawler.py --version
```

> On first run, `dogcrawler.py` also checks and auto-installs missing packages/Chromium automatically.

### System Requirements
- **OS:** Kali Linux, Ubuntu/Debian, Linux, macOS, Windows 10/11
- **Python:** 3.10+
- **Browser:** Chromium or Google Chrome (auto-detected)
- **Optional (for `.onion` sites):** Tor daemon (`sudo apt install tor && sudo systemctl start tor`)

---

## ⚡ Usage Examples

```bash
# Basic runtime JavaScript tree crawl (no wordlist required)
dogcrawler -u https://example.com

# Fast crawl + interactive tree.html & report.json
dogcrawler -u https://example.com --speed fast

# Stealth crawl for Cloudflare / rate-limited websites
dogcrawler -u https://example.com --speed stealth --delay 1000

# Full crawl with wordlist (uses 24 built-in backup/config/server extensions automatically)
dogcrawler -u https://example.com -w /path/to/wordlist.txt

# Custom extensions wordlist file (one extension per line)
dogcrawler -u https://example.com -w wordlist.txt -e extensions.txt

# Disable default extensions
dogcrawler -u https://example.com -w wordlist.txt -e none

# Crawl with passive crt.sh (CT) + Wayback Machine CDX discovery
dogcrawler -u https://example.com --passive -w wordlist.txt

# Authenticated crawling (headers + cookies) with logout exclusion & param dedup
dogcrawler -u https://example.com \
  -H "Authorization: Bearer YOUR_TOKEN" \
  --cookie "session=abc123; role=user" \
  --exclude "logout|signout|delete" \
  --dedup-params \
  --resume

# Crawl a list of target URLs (each saved in its own domain folder)
dogcrawler -l targets.txt --speed fast -w wordlist.txt

# Crawl a Tor .onion hidden service (DNS-leak protection ON automatically)
dogcrawler -u http://examplehiddenservice.onion --tor
dogcrawler -u examplehiddenservice.onion --tor-port 9150

# Route through a proxy (e.g. Burp Suite)
dogcrawler -u https://example.com --proxy http://127.0.0.1:8080
```

---

## 🎛️ Speed Profiles (`--speed`)

| Profile | Chromium Tabs | Fuzz Workers | Base Delay | Post-Load Wait | Best For |
|---|---:|---:|---:|---:|---|
| `stealth` | `1` | `5` | `600ms` | `1200ms` | Cloudflare / strict WAF / rate-limited sites |
| `slow` | `2` | `10` | `250ms` | `1000ms` | Sensitive production apps |
| `normal` *(default)* | `3` | `25` | `0ms` | `900ms` | Balanced everyday crawling |
| `fast` | `6` | `50` | `0ms` | `500ms` | Fast sites & staging environments |
| `turbo` | `10` | `90` | `0ms` | `250ms` | Local labs & high-capacity targets |

> Explicit `-c`, `--fuzz-concurrency`, `--delay`, or `--wait` flags always override preset defaults.

---

## 🛠️ CLI Flags Reference

| Flag | Description | Default |
|---|---|---|
| `-u`, `--url` | Target website URL (or pass positionally) | — |
| `-l`, `--list` | Path to file containing multiple target URLs (one per line) | — |
| `-w`, `--wordlist` | Wordlist file path for Phase 3 recursive folder fuzzing | None |
| `-e`, `--extensions` | Comma-separated list **or** file path wordlist (`none` to disable) | Built-in (24) |
| `--fuzz-depth` | Maximum recursion depth for newly discovered folders | `2` |
| `--mc` / `--fc` | Match / filter HTTP status codes during fuzzing (e.g. `200,301,403`) | Smart defaults |
| `--speed` | Speed preset: `stealth`, `slow`, `normal`, `fast`, `turbo` | `normal` |
| `-c`, `--concurrency` | Concurrent Chromium tabs during tree crawl | Preset |
| `--fuzz-concurrency` | Concurrent HTTP workers during wordlist fuzzing | Preset |
| `-d`, `--depth` | Maximum directory tree depth (`-1` for unlimited) | `5` |
| `-m`, `--max-pages` | Maximum internal pages to render (`0` for unlimited) | `200` |
| `--timeout` | Per-page timeout in seconds | `18` (`45` w/ Tor) |
| `--wait` | Post-load JS wait in milliseconds | Preset |
| `--delay` | Base delay between requests in milliseconds | Preset |
| `--seq-gap` | Consecutive misses/404s allowed in sequence enumeration | `5` |
| `--seq-max` | Maximum generated probes per detected sequence pattern | `100` |
| `--no-sequence` | Disable automatic numeric/alphabetic sequence enumeration | Off |
| `-H`, `--header` | Custom HTTP header (repeatable) | None |
| `--cookie` | Cookie header string (`k=v; k2=v2`) | None |
| `--follow-subdomains` | Also actively crawl discovered subdomains | Off |
| `--exclude` | Regex pattern of URLs to skip crawling | None |
| `--dedup-params` | Deduplicate `parameter.txt` by path + parameter names | Off |
| `--passive` | Query crt.sh (CT) & Wayback Machine CDX passively | Off |
| `--tor` | Route all crawling (incl. `.onion` & DNS) through Tor SOCKS5 | Auto for `.onion` |
| `--tor-port` | Custom Tor SOCKS5 port (auto-detects `9050` or `9150`) | Auto |
| `--proxy` | HTTP/SOCKS proxy URL | None |
| `--user-agent` | Custom User-Agent header | Real Chromium UA |
| `--no-headless` | Show Chromium window instead of headless mode | Off |
| `--no-scroll` | Disable SPA auto-scroll | Off |
| `--no-click` | Disable safe tab/accordion/details clicking | Off |
| `--no-second-pass` | Skip 2nd-pass Chromium crawl on Phase 2.5/3 HTML hits | Off |
| `--no-sourcemaps` | Disable `.js.map` source-map parsing | Off |
| `--no-secrets` | Disable JS/JSON secret & token scanning | Off |
| `--no-report` | Skip generating `tree.html` and `report.json` | Off |
| `--resume` | Resume an interrupted scan from checkpoint | Off |
| `-v`, `--version` | Display version and exit | — |

---

## 📁 Output Files

Every scan automatically creates a folder named after the target domain inside your current working directory (e.g. `./example.com/`) and flushes results in real time:

| File | Contents |
|---|---|
| `internal.txt` | Main domain pages & endpoints |
| `external.txt` | External third-party URLs (social media, CDNs, etc.) |
| `other.txt` | Static & direct resource URLs (`.jpg`, `.gif`, `.js`, `.css`, `.pdf`, `.zip`, fonts, media) |
| `parameter.txt` | Parameterized URLs containing `=` (supports `--dedup-params`) |
| `subdomain.txt` | Discovered subdomain URLs of the main domain |
| `forms.txt` | Discovered HTML forms (`[METHOD] action  inputs: ...`) |
| `websockets.txt` | Discovered `ws://` & `wss://` WebSocket endpoints |
| `secrets.txt` | High-signal tokens, API keys, JWTs, private key blocks, GraphQL hints |
| `urls_meta.jsonl` | Real-time JSONL metadata (`status`, `content_type`, `size`, `method`, `post_keys`, `source`) |
| `tree.html` | Interactive dark-mode collapsible website tree report with search & filters |
| `report.json` | Structured JSON export of the entire scan |

### Built-In Default Fuzzing Extensions (24)
```text
php, bak, old, orig, save, swp, txt, zip, tar.gz, sql, env, conf,
config, ini, json, xml, log, inc, dist, js, html, asp, aspx, jsp
```

---

## 🔄 Changelog

### v3.0 (Latest)
- Native **Headless Chromium CDP** engine (zero Node.js / Playwright driver overhead)
- **5-Phase Tree Architecture**: Discovery + Chromium CDP + Sequence Enum + Recursive Fuzzing + 2nd-Pass Crawl
- Added **Open Shadow DOM**, **CSS `url()`/`@import`**, **JSON API URLs**, **HTML comments**, **`__NEXT_DATA__`/`__NUXT__`**, dynamic `import()`, **5 MB JS bundles**, and **`.js.map` source maps**
- Added **`forms.txt`**, **`websockets.txt`**, **`secrets.txt`**, **`urls_meta.jsonl`** (`method` + `post_keys`), **`tree.html`**, and **`report.json`**
- Added **`--tor` / `--tor-port`** with DNS-leak protection, **`--passive`** (crt.sh + Wayback), **`--speed`** presets, **`-l`** batch URL list, **`-e`** extension wordlist file, and **`--resume`** checkpoints
- Added **asset ancestor folder walking** (`/assets/` → `/assets/vendor/` → `/assets/vendor/js/`)
- Added **Cloudflare / HTTP 429 recovery**, `/cdn-cgi/` filter, real-version User-Agent syncing, and Chromium `chrome-error://` (Dinosaur Game) filter
- Added **multi-module SHA-256 integrity & owner attribution lock**
- Added Windows `.cmd` launcher support in `install.py`

### v1.0.0
- Initial release with dual crawling modes, `.onion` support, and basic categorization.

---

## 📞 Contact & Support

### 🎯 Developed by **PREKASH TECH**

- **GitHub:** [github.com/Prekarshamaxx123](https://github.com/Prekarshamaxx123)
- **Email:** [slcybertube@gmail.com](mailto:slcybertube@gmail.com)
- **WhatsApp:** `+94721986326`

- **Bug Reports & Feature Requests:** [Open a GitHub Issue](https://github.com/Prekarshamaxx123/dog-crawler/issues)
- **Educational Use:** Priority support

---

## ⚠️ Legal Disclaimer

**DogCrawler** is developed strictly for **educational purposes, defensive website auditing, and authorized security testing only**. Users must obtain explicit written authorization before crawling or testing any website or network they do not own. The author (**Prekarshamaxx123 / PREKASH TECH**) is not responsible for any misuse or damage caused by this software.

---

<div align="center">

**🐕 DogCrawler v3.0 — Modern Tree-Based Runtime Web Crawler**

If this tool helps your workflow, please consider giving it a ⭐ on GitHub!

<sub>© 2026 Prekarshamaxx123 (PREKASH TECH). All Rights Reserved.</sub>

</div>
