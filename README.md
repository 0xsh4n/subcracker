# SubCracker

Escalating reconnaissance pipeline for bug bounty hunters and security researchers.

<p align="center">
  <img src="https://img.shields.io/badge/Version-3.0-blue.svg" alt="Version 3.0">
  <img src="https://img.shields.io/badge/Python-3.7+-green.svg" alt="Python 3.7+">
  <img src="https://img.shields.io/badge/License-MIT-red.svg" alt="License">
</p>

## Overview

SubCracker v3 is no longer just a subdomain brute-forcer. It is a **three-phase
pipeline** that escalates from mapping the attack surface, to fingerprinting and
detecting misconfigurations, to confirming findings with non-destructive
validation — the same path a human bug hunter walks.

```
  PHASE 1 · RECON      PHASE 2 · DETECT        PHASE 3 · EXPLOIT
  ───────────────      ────────────────        ─────────────────
  passive OSINT        tech fingerprinting     confirm takeovers
  wordlist brute       takeover signatures     active path probing
  website crawl        CORS / headers          reflection checks
  smart mutations      exposed-service ports   severity + repro steps
```

Each phase is cumulative and selected with `--mode`:

| Mode | What runs |
|------|-----------|
| `recon` | discovery + live-host resolution (default) |
| `detect` | recon **+** fingerprinting, takeover & misconfig detection |
| `exploit` | detect **+** finding confirmation (add `--active` for probing) |
| `full` | everything |

## Key features

- **Phased escalation** — `recon → detect → exploit`, pick how far to go
- **Passive OSINT** — crt.sh, HackerTarget, AlienVault OTX, RapidDNS, Anubis (no API keys)
- **Target-specific wordlist builder** — give it a domain and it harvests real
  tokens for *that* site (OSINT + certificate transparency, the Wayback Machine,
  and a live-site scrape), then mutates them into a tuned wordlist
- **Smart wordlist engine** — feedback-driven mutation that *learns the target's
  naming conventions* from hosts that actually resolve, then re-scans (dnsgen /
  altdns / gotator class)
- **Subdomain takeover fingerprinting** — a signature DB (S3, GitHub Pages,
  Heroku, Azure, Shopify, Fastly, Zendesk, …) matched against the CNAME chain
  and response body, not just "the CNAME doesn't resolve"
- **Technology fingerprinting** — headers + body signatures
- **Misconfiguration signals** — permissive CORS, missing security headers, open
  directory listings, sensitive open service ports
- **Active validation** *(opt-in, non-destructive)* — probes for exposed
  `.git/`, `.env`, actuators, Swagger, backups, etc. and confirms them against
  content signatures; benign reflected-parameter check
- **Ranked findings** — severity-scored (INFO→CRITICAL), with evidence and
  reproduction steps, exported to JSON + HTML
- **Outputs** — TXT, host+status TXT, JSON, CSV, findings JSON, interactive HTML report
- **Optional local web console** and **page screenshots** (Playwright)

## Installation

```bash
git clone https://github.com/0xsh4n/subcracker.git
cd subcracker
pip install -r requirements.txt
```

No new third-party dependencies were added in v3 — the engine uses the same
`requests` / `dnspython` / `beautifulsoup4` / `rich` / `tldextract` stack.

## Quick start

```bash
# Classic recon (resolve a wordlist)
python subcracker.py -u example.com -w subdomains.txt

# Recon with passive OSINT + the smart mutation engine
python subcracker.py -u example.com --passive --smart --mode recon

# Detect: fingerprint live hosts, find takeovers and misconfigs
python subcracker.py -u example.com --passive --mode detect --report

# Full pipeline with active, non-destructive probing
python subcracker.py -u example.com --passive --smart --mode full --active --report
```

## Wordlist generation

Three ways to build a list, from generic to target-tuned:

**1. Target-specific (recommended)** — give it a domain and it harvests real
tokens for *that* site, then mutates them:

```bash
# OSINT + Wayback Machine, tuned to the target
python subcracker.py --generate-wordlist acme.txt -u acme.com

# also scrape the live site's vocabulary; skip the Wayback source
python subcracker.py --generate-wordlist acme.txt -u acme.com --scrape --no-wayback
```

Sources: crt.sh / HackerTarget / OTX / RapidDNS / Anubis (known & historical
subdomains), the Wayback Machine CDX API (archived hostnames + path words), and
an optional shallow site scrape. Real observed labels are emitted first, then
mutations of them, then the target's vocabulary expanded with env/infra affixes.

**2. Static expansion from seed words** — environments (dev/qa/uat/stage/prod/
sandbox…), infra (api, vpn, jenkins, grafana, vault, k8s…), regions
(us-east-1, eu, apac…), numbering and joins:

```bash
python subcracker.py --generate-wordlist out.txt --seed-words acme portal billing --max-generated 50000
```

**3. Feedback-driven mutation during a scan (`--smart`)** — tokenizes the hosts
that resolved, learns the patterns the target actually uses (environment tags,
zero-padded numbering, hyphenation), and generates high-signal candidates:
environment swaps (`api-dev` → `api-prod`, `api-qa`), numeric walks
(`web01` → `web02`, `web03`), and infra/region decorations — then re-resolves
and repeats for `--mutation-rounds` iterations.

All candidates are streamed to disk, deduplicated, DNS-label validated, and
emitted in priority order so a capped run spends its budget on the best guesses.

## Command line options

| Option | Description |
|--------|-------------|
| `-u, --url` | Target URL or domain |
| `--mode {recon,detect,exploit,full}` | How far to escalate (default: `recon`) |
| `-w, --wordlist` | One or more subdomain wordlists |
| `--passive` | Query passive OSINT sources |
| `--crawl` / `--crawl-depth` / `--crawl-timeout` / `--max-crawl-urls` | Website crawling |
| `--smart` | Enable the feedback-driven mutation engine |
| `--mutation-rounds` | resolve→learn→mutate rounds for smart mode (0-5, default 2) |
| `--generate-wordlist OUTPUT` | Generate a wordlist and exit (target-specific when `-u` is given, else from `--seed-words`) |
| `--seed-words ...` | Seed words for static generation |
| `--no-wayback` | Disable the Wayback Machine source in target wordlist generation |
| `--scrape` | Scrape the live site for vocabulary in target wordlist generation |
| `--max-generated` | Cap per generation pass |
| `--ports` | Ports to scan on live hosts (default `80,443,8080,8443`) |
| `--check-takeover` | (compat) enable takeover detection; implies `--mode detect` |
| `--active` | Active non-destructive probing (implies `--mode exploit`) |
| `--rate-limit` | Seconds between active probes per worker |
| `-t, --threads` | Threads (1-200, default 50) |
| `--timeout` | HTTP/DNS timeout seconds |
| `--dns-servers` | Custom DNS servers |
| `--user-agent` | Custom User-Agent |
| `--ignore-ssl-errors` | Ignore TLS certificate errors |
| `--report` | Generate an HTML report |
| `-o, --output-dir` | Output directory (default `output`) |
| `-v, --verbose` | `-v` / `-vv` verbosity |
| `--web` / `--web-host` / `--web-port` | Local web console |
| `--version` | Show version |

## Output files

Written to the output directory (prefixed `<domain>_<timestamp>`):

- `_subdomains.txt` — live hosts
- `_subdomains_status.txt` — host + HTTP status (`no-http` when DNS resolved only)
- `_hosts.json` — full per-host detail (tech, ports, findings)
- `_results.csv` — spreadsheet-friendly summary
- `_findings.json` — ranked findings with evidence and repro (when any exist)
- `_report.html` — interactive report (with `--report`)
- `subcracker.log` — detailed log

## Architecture

```
subcracker.py          CLI — argparse -> ScanConfig -> Pipeline
engine/
  models.py            ScanConfig, Host, Finding, Severity, Phase
  net.py               Prober: DNS, HTTP, port scanning
  wordgen.py           SmartWordlistEngine (static + feedback mutation)
  sources.py           OSINT / Wayback / site-scrape data sources
  harvest.py           TargetHarvester: domain -> target-specific wordlist
  recon.py             passive OSINT, wordlists, crawling
  detect.py            fingerprinting, takeover, misconfig signals
  validate.py          non-destructive confirmation + active probing
  fingerprints.py      signature data (takeover, tech, sensitive paths)
  report.py            TXT / JSON / CSV / HTML writers
  pipeline.py          orchestrator: recon -> detect -> exploit
  console.py / util.py shared console + helpers
```

## Optional web console

```bash
pip install -r requirements-web.txt
python subcracker.py --web
```

The console gives full control over the pipeline — phase, sources (passive /
smart / crawl / active), threads, timeout, ports, mutation rounds, active
rate-limit, custom DNS servers and TLS handling (under **Advanced options**) —
plus a **Stop** button to cancel a running scan and a **target wordlist
builder** (OSINT + Wayback + optional scrape) with one-click download. It shows
live hosts and ranked findings and exports hosts/CSV. Keep it bound to localhost
unless you have separately secured it. Screenshots need Playwright:
`pip install playwright && playwright install chromium`.

## Example — bug bounty recon to findings

```bash
python subcracker.py -u target-company.com \
  --passive --smart --mode full --active \
  -t 100 --report --ignore-ssl-errors
```

Pulls passive sources, brute-forces + mutates the wordlist, fingerprints every
live host, flags takeovers / CORS / exposed services, confirms exposed paths,
and writes a ranked HTML + JSON findings report.

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

For authorized security testing only. The `--active` phase sends additional
requests to the target; only run it against assets you are explicitly permitted
to test (your own systems or an in-scope bug bounty program). Unauthorized
scanning may violate laws and program rules. You are responsible for your use of
this tool.
