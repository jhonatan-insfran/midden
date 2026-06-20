# Midden

**A passive external attack-surface / OSINT reconnaissance platform.** Point it at a domain and it builds a complete picture of that organization's public exposure — infrastructure, leaks, reputation, email posture — **without ever sending a single packet to the target.**

![Scanning: 100% passive](https://img.shields.io/badge/scanning-100%25%20passive-2ea44f)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![Node 18+](https://img.shields.io/badge/node-18%2B-339933?logo=node.js&logoColor=white)
![React + TypeScript](https://img.shields.io/badge/react-TypeScript-61DAFB?logo=react&logoColor=white)

> A portfolio project: a modular passive-collector pipeline, a calibrated scoring model, a Maltego-style infrastructure graph, and month-over-month change monitoring.

---

## What it is

A web application that performs **100% passive** reconnaissance of a domain. It never touches the target's systems: it only queries **public, third-party sources** (Certificate Transparency logs, public DNS, RDAP, the Wayback Machine, breach indexes, reputation feeds, etc.). Because nothing is sent to the target, there is **no intrusion and no legal risk** in the discovery itself.

The result is an inventory of a target's external exposure, scored by severity and confidence, mapped onto an interactive graph, and exported as a clean report.

## ⚖️ Ethics & Scope

This tool is **passive by design** — it reads only information that is already public. Even so, please use it responsibly:

- **Only run it against assets you own, or targets you have explicit written authorization to assess.** Do not point it at organizations you have no permission to investigate.
- It is intended for **educational, research, and defensive** purposes — understanding and reducing your own attack surface.
- "Passive" means the discovery phase touches no target systems; acting on the findings against a system you don't own may still be illegal. Stay within scope and the law.

## Features

### 🌐 Infrastructure & DNS
- **Subdomain discovery** from multiple independent passive sources: Certificate Transparency (crt.sh, CertSpotter), HackerTarget, RapidDNS, SecurityTrails (historical DNS), and the urlscan.io index.
- **Native host → IP resolution** (pure-Python DNS, no external binaries) with RDAP/PTR ownership, **CDN/cloud attribution**, and consolidation of edge IPs behind a provider into a single finding.
- **Historical URLs** from the Wayback Machine, including a sweep for sensitive archived paths.
- DNS records, DNSSEC/CAA hardening, TLS certificate analysis, HTTP security headers, and technology fingerprinting with CVE linking.

### 🔑 Leaks & secrets
- **Breach / credential exposure** for the domain (Have I Been Pwned).
- **Infostealer infections** — credentials of the domain found in malware logs (HudsonRock), redacted by default.
- **Secrets in public code** — calibrated, low-false-positive detection of leaked API keys / credentials in GitHub and GitLab (opt-in), plus secrets exposed in the site's own public JavaScript.
- **Open cloud buckets** matching the organization (GrayhatWarfare) — index-only, never accessing bucket contents.

### 🛡️ Reputation & impersonation
- **Threat-intel reputation** via VirusTotal and abuse.ch / URLhaus.
- **Typosquatting** — look-alike domains registered by third parties.
- **Subdomain takeover** — dangling CNAMEs pointing at unclaimed third-party services.

### 📧 Email security
- SPF / DKIM / DMARC posture and spoofability analysis.

## Scoring engine

Every finding carries two orthogonal signals:

- **Severity** — `info` / `low` / `medium` / `high`.
- **Confidence** — `confirmed` / `probable` / `possible`, derived from the source and the nature of the evidence.

These combine into a single **0–10 exposure score** dominated by *confirmed severity* rather than raw volume (noise doesn't inflate it). The engine is enriched with:

- **CISA KEV** — CVEs that are *actually being exploited in the wild* are prioritized over merely "potential" version-matched CVEs.
- **CDN/cloud attribution** — a KEV on a shared Cloudflare/CloudFront/AWS IP is *not* attributed to the target (it could belong to another tenant), so it doesn't falsely spike the score.

## Data model & link graph

Findings persist across scans in a SQLite store keyed by a stable per-finding *fingerprint*, which enables:

- **A Maltego-style infrastructure graph** — nodes for domains, subdomains, IPs, ASNs, certificates and CVEs, connected by edges (`resolves_to`, `belongs_to`, `has_ns`, `child_of`, …). It renders both in the **interactive UI** and inside the **PDF report**.
- **Month-over-month monitoring** — a diff between scans shows exactly what appeared, what was resolved, and what persists. A source failing never marks a finding "resolved", so monitoring stays honest.

## Interactive UI

A React/TypeScript front end to navigate findings, drill in by **confidence and severity**, explore the entity graph, and review the per-target exposure summary.

## Output

- A **teaser report** (counts by category, evidence hidden) and a **full sanitized PDF** (exact locations redacted where appropriate), both written in **plain business language** — no raw CVE strings or jargon.
- Structured **XML export** for downstream automation.

## Architecture

A modular **collector pipeline**: each source is an isolated collector that fails independently (a down source never breaks the scan), with retry/back-off, on-disk HTTP caching, and carry-forward of prior findings.

```
FastAPI (async) backend  ·  React + TypeScript (Vite) frontend  ·  SQLite (WAL)
        │
        ├── collectors/passive/   one module per source
        ├── core/                 scanner · confidence · exposure · ip_intel · graph · diff
        └── export/               html · pdf · xml reports
```

Runs **cross-platform** — Linux and Windows.

## Installation & usage

**Requirements:** Python 3.12+, Node 18+.

```bash
# 1. Backend deps
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 2. Configuration (all API keys are optional; collectors auto-disable if missing)
cp .env.example .env            # then fill in any keys you have

# 3. Frontend build
cd frontend && npm install && npm run build && cd ..

# 4. Run
bash start.sh                   # Linux/macOS
start.bat                       # Windows
```

Then open the app in your browser, add a target domain, and launch a passive scan.

API keys are entirely optional — the relevant collectors simply auto-disable when a key is absent, so the platform is fully usable out of the box with the no-key sources (Certificate Transparency, RDAP, DNS, Wayback, and more).

### Report identity

The brand, author and contact shown on the generated reports are **not hardcoded** — set them in your `.env` so the output carries your own identity:

```bash
REPORT_BRAND="Security Research"          # brand / banner on the report
REPORT_AUTHOR="Your Name"                 # appears as the report author
REPORT_CONTACT="your@email"               # contact line in the signature
REPORT_DOC_TITLE="External Exposure Report"   # optional, neutral document title
```

If these are left at their neutral placeholder defaults, the report renders with those placeholders rather than any personal data.

## Author

Created by **Jhonatan Insfrán**.

## License

[MIT](LICENSE) © 2026 Jhonatan Insfrán.
