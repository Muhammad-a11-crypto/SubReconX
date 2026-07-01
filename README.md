# SubReconX

**Multi-source subdomain enumeration & attack-surface recon framework.**

SubReconX chains passive OSINT, active DNS brute-force, live HTTP/HTTPS
probing, WAF/CDN/technology fingerprinting, subdomain-takeover checks, and
directory/path brute-forcing into one terminal-native recon workflow — then
exports everything to JSON, CSV, and a dark "red-team" HTML report.

> ⚠️ **Authorized use only.** Only run SubReconX against domains you own or
> have explicit written permission to test (e.g. an in-scope bug-bounty
> target or an authorized penetration test). Unauthorized scanning of
> systems you don't have permission to test may be illegal in your
> jurisdiction — you are solely responsible for how you use this tool.

---

## Features

| Module | What it does |
|---|---|
| **Passive OSINT** | Queries 11 sources in parallel (crt.sh, HackerTarget, AlienVault OTX, RapidDNS, CertSpotter, URLScan.io, Anubis, BufferOver, ThreatCrowd, SecurityTrails-Free, Sublist3r API) |
| **Wildcard DNS check** | Detects wildcard DNS records up front and auto-filters false-positive brute-force hits |
| **Active DNS brute-force** | Fast threaded resolution against a built-in wordlist (or your own) |
| **Live HTTP/HTTPS probe** | Threaded probing of every discovered host, capturing status code, title, server header, response size |
| **WAF detection** | 15+ WAF signatures (Cloudflare, Akamai, Imperva, AWS WAF, F5, Sucuri, Fortinet, and more) |
| **CDN detection** | 13 CDN providers (Cloudflare, Fastly, CloudFront, Azure CDN, Google Cloud CDN, Vercel, Netlify, etc.) |
| **Technology fingerprint** | CMS/framework/server detection (WordPress, Laravel, Django, React, Nginx, IIS, etc.) |
| **Subdomain takeover check** | Fingerprints dangling-CNAME takeover signatures across 18 platforms |
| **Directory / path brute-force** | Checks 200+ common admin panels, config files, backups, and API paths on live hosts |
| **Reporting** | JSON + CSV + a dark, terminal-styled HTML report with live stat cards and full findings tables |

---

## Installation

```bash
git clone https://github.com/Muhammad-a11-crypto/SubReconX.git
cd SubReconX
pip install -r requirements.txt
chmod +x subreconx
```

Everything below assumes you run commands from inside the `subreconx/`
folder using the `subreconx` launcher. If you prefer, `python3 subreconx.py`
works identically.

---

## Usage

Every command starts with the tool name, `subreconx`.

### One command, full recon (recommended)

Runs wildcard check → passive OSINT (11 sources) → active brute-force →
live probe → WAF/CDN/tech fingerprint → takeover check → JSON/CSV/HTML
report, all in a single pass:

```bash
subreconx -d target.com --all
```

### Full recon + directory brute-force

Adds an additional stage that brute-forces admin panels, config files,
backups, and API paths on the top live hosts:

```bash
subreconx -d target.com --all --dirbrute
```

### Passive OSINT only

```bash
subreconx -d target.com --passive-only
```

### Active DNS brute-force only

```bash
subreconx -d target.com --brute-only
```

### Standalone module commands

Each of these runs a single check directly against the target domain and
prints the result to screen — no full pipeline required:

```bash
subreconx -d target.com --waf         # WAF detection only
subreconx -d target.com --cdn         # CDN detection only
subreconx -d target.com --tech        # Technology fingerprint only
subreconx -d target.com --takeover    # Subdomain takeover check only
subreconx -d target.com --wildcard    # Wildcard DNS check only
subreconx -d target.com --dirscan     # Directory/path brute-force only
```

### Useful flags

```bash
-d, --domain      Target domain (required)
-w, --wordlist     Subdomain wordlist (default: wordlist.txt)
-W, --dirlist      Directory wordlist (default: dirlist.txt)
-o, --output       Output file prefix (default: reports/subreconx_report)
-t, --threads      Thread count (default: 100)
--no-live          Skip live HTTP/HTTPS probing
--no-wildcard      Skip the wildcard DNS pre-check
--no-open          Don't auto-open the HTML report in your browser
```

### Examples

```bash
# Full scan, 150 threads, custom subdomain wordlist, no browser auto-open
subreconx -d target.com --all -t 150 -w mylist.txt --no-open

# Full scan with custom output prefix
subreconx -d target.com --all -o reports/target_2026
```

---

## Output

Each scan produces (by default, under `reports/`):

- `subreconx_report.json` — full machine-readable results
- `subreconx_report.csv` — flat table of live hosts + fingerprint data
- `subreconx_report.html` — dark, red-team styled report with:
  - live stat cards (subdomains, live hosts, WAF/CDN counts, takeover risks)
  - full subdomain + resolved-IP table
  - live host fingerprint table (status, server, WAF, CDN, tech, takeover)
  - directory brute-force results per target

---

## Reducing false positives

- The wildcard DNS pre-check runs automatically before brute-forcing and
  strips out any brute-force hits that just resolve to the wildcard record.
- Live probing only reports a host as "live" if it actually returns an
  HTTP/HTTPS response.
- WAF/CDN/technology/takeover fingerprints require a specific header,
  cookie, or body signature match — not a guess — to reduce noise.

No automated recon tool can guarantee zero false positives against every
possible target configuration; always manually verify high-value findings
(especially takeover risks) before acting on them.

---

## Project structure

```
subreconx/
├── subreconx          # launcher wrapper (chmod +x)
├── subreconx.py        # CLI entrypoint / pipeline orchestration
├── banner.py           # CLI banner + section headers + table printer
├── passive.py          # 11 passive OSINT sources
├── wildcard.py          # wildcard DNS detection/filtering
├── bruteforce.py        # threaded DNS brute-force
├── liveprobe.py          # threaded HTTP/HTTPS probing
├── waf.py                # WAF signature detection
├── cdn.py                 # CDN signature detection
├── techdetect.py           # technology fingerprinting
├── takeover.py              # subdomain takeover fingerprinting
├── dirbrute.py               # directory/path brute-force
├── report.py                  # JSON/CSV/HTML report generation
├── templates/report.html       # dark red-team HTML report template
├── wordlist.txt                 # subdomain brute-force wordlist
├── dirlist.txt                   # directory brute-force wordlist
├── requirements.txt
└── README.md
```

---

## Requirements

- Python 3.8+
- See `requirements.txt` (`requests`, `colorama`, `dnspython`, `jinja2`, `tqdm`)

---

## Credits

Created by **Muhammad Zubair & Menahil Munir**.

## Disclaimer

This tool is provided for educational and authorized security-testing
purposes only. The authors accept no liability for misuse. Always obtain
explicit written authorization before scanning any target you do not own.
