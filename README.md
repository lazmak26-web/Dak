# LEAK3RS

A terminal reconnaissance toolkit for **Termux, Linux and Windows**: ports and banners, DNS, WHOIS, TLS, subdomains, archived URLs, web security review, technology and WAF fingerprinting, crawling — from one dashboard, with saved reports. It runs only in the terminal (no web version). Every module also has a direct command for scripts.

> **Authorized use only.** Scan only systems you own or have explicit written permission to assess. You are responsible for complying with applicable laws and service terms.

![Dashboard](docs/screenshots/dashboard.svg)

## Install

### Termux (Android)

```bash
pkg update
pkg install python git -y
python -m pip install git+https://github.com/lazmak26-web/Dak.git
```

(Termux does not allow upgrading pip with pip; `pkg upgrade` updates it.)

### Linux (Kali, Ubuntu, Debian, …) and macOS

```bash
python3 -m pip install git+https://github.com/lazmak26-web/Dak.git
# or, where the system Python is protected:
pipx install git+https://github.com/lazmak26-web/Dak.git
```

### Windows (cmd or PowerShell)

1. Install Python 3.9+ from [python.org](https://www.python.org/downloads/) and tick **Add python.exe to PATH**.
2. Install Git for Windows ([git-scm.com](https://git-scm.com/download/win)), needed for `pip install git+…`.
3. In **cmd** or PowerShell:

```bat
py -m pip install git+https://github.com/lazmak26-web/Dak.git
leak3rs
```

If Windows says `leak3rs` is not recognized, Python's `Scripts` folder is not on PATH; use `py -m leak3rs` instead (same tool), or reinstall Python with "Add to PATH". **Windows Terminal** shows the full logo and colors; the classic console window gets the same interface with font-safe symbols.

### Upgrade

```bash
python -m pip install --upgrade git+https://github.com/lazmak26-web/Dak.git
hash -r        # Termux/Linux only
```

Coming from a version before 1.3 (package `dak-recon-cli`)? Remove it first: `python -m pip uninstall -y dak-recon-cli`.

## Dashboard

```bash
leak3rs
```

| Key | Module | What you get |
|-----|--------|--------------|
| **Network** | | |
| `01` | Port Scanner | TCP connect scan with presets (`top`, `top100`, `web`, `all`) or ranges, and **service banners** (SSH/FTP/SMTP greetings, HTTP status + Server) |
| `02` | DNS Records | A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, **SPF and DMARC** checks, and a **zone transfer (AXFR)** test on every nameserver |
| `03` | WHOIS & IP Info | Registrar, creation/expiry dates, status, nameservers, DNSSEC (RDAP, falling back to classic WHOIS — works for ccTLDs such as `.ma`), plus IP owner, ASN and location |
| `04` | SSL/TLS Inspector | Trust (chain + hostname), issuer, expiry countdown, SANs, cipher, and which TLS versions are accepted (flags TLS 1.0/1.1) |
| **Domain** | | |
| `05` | Subdomain Finder | Quick (36) or extended (160) wordlist, custom wordlist, **crt.sh certificate transparency**, threaded resolution, **wildcard-DNS filtering**, **takeover hints** for CNAMEs to GitHub Pages, Heroku, S3, Azure… |
| `06` | Wayback URLs | Archived URLs from web.archive.org, grouped into hosts, URLs with parameters and interesting files (`.bak`, `.sql`, `.env`, `.zip`, …) |
| **Web** | | |
| `07` | Directory Discovery | Quick (23) or extended (151) paths — backups, `.git`, `.env`, configs, admin panels — custom lists, extensions, **soft-404 filtering**, sensitive-file warnings |
| `08` | Headers & Security | 7 security headers with explanations, version leaks, **cookie flags**, **CORS misconfiguration**, risky HTTP methods |
| `09` | Technology Detection | 49 signatures (42 technologies) across headers, cookies, meta generator and page source, **with versions** when visible |
| `10` | WAF / CDN Detection | Cloudflare, Akamai, CloudFront, AWS WAF, Imperva, Sucuri, F5, Fastly, Azure, Vercel, … plus an optional blocked-request test |
| `11` | Web Crawler | Same-site crawl: **endpoints inside JavaScript**, forms and their fields, emails, HTML comments, external hosts |
| `12` | Robots & Sitemaps | Disallowed paths, sitemap URLs (including sitemap indexes), `security.txt` contact |
| **Automation** | | |
| `13` | Full Recon | Pick any of the 15 modules, run them in order, get a summary table and a saved report |
| `14` | Settings | Timeouts, threads, reports folder, auto-save, layout |

Each module asks only what it needs (target first), fills sensible defaults, shows a confirmation, then runs with live progress. After a scan:

```
  [1] Run again    [2] Main menu    [3] Save report    [0] Exit
```

**Save report** writes a JSON and a Markdown file to `~/leak3rs-reports/` (change it in Settings — on Termux, run `termux-setup-storage` once and use `~/storage/shared/leak3rs` to see reports in your phone's file manager). Full Recon saves automatically.

![Port scanner with banners](docs/screenshots/port-scanner.svg)

![Headers & security](docs/screenshots/headers-security.svg)

### Navigation

| Input | Action |
|-------|--------|
| `Enter` | Accept the default shown in `[brackets]` |
| `b` | Back one question (from the first question: back to menu) |
| `m` | Main menu |
| `Ctrl+C` | During a scan: stop and keep what was found. At a prompt: back to menu. On the menu: exit |
| `Ctrl+D` (Windows: `Ctrl+Z` then Enter) | Exit |

### Full recon

![Full recon summary](docs/screenshots/full-recon.svg)

Modules that need a domain (DNS, subdomains, Wayback) are skipped for IP targets. If one module fails — a site without HTTPS, a busy crt.sh — the rest still run.

### Layout

The interface adapts to the terminal on every screen: **wide** (76+ columns), **normal** (52–75) and **compact** (Termux in portrait). Short screens get a smaller logo. Non-UTF-8 terminals get an ASCII logo and symbols.

<img src="docs/screenshots/dashboard-termux.svg" alt="Compact layout" width="360">

## Direct commands

```bash
leak3rs --help
leak3rs --version

leak3rs ports example.com --ports top100 --banners
leak3rs dns example.com --axfr
leak3rs whois example.com
leak3rs ssl example.com            # or example.com:8443
leak3rs subdomains example.com --extended --crtsh
leak3rs wayback example.com --limit 2000
leak3rs dirs https://example.com --extended --ext php,bak
leak3rs headers https://example.com
leak3rs audit https://example.com
leak3rs tech https://example.com
leak3rs waf https://example.com --probe
leak3rs crawl https://example.com --depth 2 --max-pages 60
leak3rs robots https://example.com
leak3rs forms https://example.com
leak3rs csp https://example.com
leak3rs exposure https://example.com

leak3rs scan https://example.com --modules ports,dns,ssl,audit,tech,waf,forms,csp,exposure -o ./reports
```

Options on every command: `--json` (machine-readable output), `--timeout SECONDS`, `--threads N`, `-o/--output DIR` (save a JSON + Markdown report). `--wordlist FILE` works for `subdomains` and `dirs`.

The original commands (`ports`, `subdomains`, `dirs`, `headers`, `scan`) behave as before; their new flags are optional.

## Where the data comes from

| Module | Talks to |
|--------|----------|
| Ports, banners, directories, headers, tech, WAF, crawler, robots, TLS | the target only |
| DNS, AXFR | your DNS resolver and the target's nameservers |
| WHOIS & IP | rdap.org, the TLD's WHOIS server, ipinfo.io |
| Subdomains | your DNS resolver; crt.sh when selected |
| Wayback | web.archive.org |

No API keys are needed.

## Project layout

```
leak3rs/
  core.py               original scanners (ports, subdomains, dirs, headers/tech)
  cli.py                entry point: dashboard or direct commands
  modules/              dnsinfo, whois, tlsinfo, passive (crt.sh, Wayback), webaudit,
                        fingerprint, crawler, robots, services (banners, takeover), report, wordlists
  ui/                   app (dashboard), theme, logo, prompts, settings, screens/
tools/                  screenshots generator and the CI checks
.github/workflows/ci.yml   tests on Linux, Windows and macOS (Python 3.9 and 3.13)
```

## Troubleshooting

- **`leak3rs: command not found`** — run `hash -r` or reopen Termux; make sure Python's scripts directory is on `PATH`. `python -m leak3rs` always works.
- **Boxes or the logo look broken** — use a font with box-drawing and block characters (Termux's default works) and a UTF-8 locale.
- **Subdomains or DNS find nothing on Termux** — Termux has no `/etc/resolv.conf`; leak3rs reads `$PREFIX/etc/resolv.conf` and otherwise uses 1.1.1.1 / 8.8.8.8.
- **crt.sh errors** — crt.sh is often overloaded; run it again a little later.
- **TLS 1.0/1.1 show "untested"** — your device's OpenSSL no longer offers them, so the server cannot be tested for them from there.

## License

MIT — see [LICENSE](LICENSE).


## External tools integration

The interactive dashboard includes **15 · External Tools**, a third-party tool
launcher/status panel for optional security and performance utilities. It detects
executables on `PATH`, displays project links, and provides guarded command
profiles for supported CLI tools. Tools are not bundled or auto-installed.

Supported entries include OWASP ZAP, Nuclei, Burp Suite, sqlmap, ffuf, Wapiti,
Dalfox, XSStrike, Merlin, CSCAN, k6, Locust, Apache JMeter, and Vegeta. Actual
availability depends on the operating system and the tool's own installation
requirements. GUI-only or custom-plan tools are shown with their status and
official project link rather than being invoked with guessed arguments.

Active testing requires an authorization confirmation and uses conservative
settings where a supported command profile is available. Load testing is kept
separate from vulnerability scanning; use a controlled performance-test plan
on infrastructure you own or have explicit permission to test. This launcher
is not a DDoS feature.


### Added read-only checks

The expanded Full Recon and CLI include `forms`, `csp`, and `exposure`. Form review never submits a form. CSP review flags common policy weaknesses but is heuristic, not a proof of exploitability. Public endpoint discovery sends HEAD requests only and does not download response bodies. These checks are intended for systems you own or are explicitly authorized to assess.
