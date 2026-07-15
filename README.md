# passive-osint-lead-radar

A **strictly passive** OSINT and external exposure discovery tool for
legitimate IT/cybersecurity business development and pre-assessment
research.

Given a CSV of potential client organizations, it collects, normalizes,
scores, and reports on **publicly visible** infrastructure signals —
using only passive, already-indexed public data sources. It produces a
Markdown report, JSON output, an AI-ready prompt, and an optional
outreach email draft per company.

## ⚠️ Passive-only — read this first

This tool **never**:
- Port scans, vulnerability scans, or fuzzes anything
- Attempts logins, brute forcing, or password spraying
- Brute forces subdomains or directories
- Crawls or fingerprints a target's servers directly
- Triggers Shodan on-demand scans or Censys live rescans
- Performs any activity that could be interpreted as unauthorized testing

It **only**:
- Queries certificate transparency logs (crt.sh)
- Resolves public DNS records for domains/subdomains that are already
  known (never brute forced)
- Queries Shodan/Censys/VirusTotal's existing, already-indexed data via
  their read-only search/report APIs

Every generated report includes this disclaimer:

> This report was generated using only passive publicly available
> information sources. No intrusive testing, scanning, exploitation,
> login attempts, or active vulnerability validation was performed.

Findings use cautious language ("publicly visible", "appears to", "may
indicate", "requires validation") and never claim a system "is
vulnerable" or "can be exploited" — this tool does not perform the
active validation that would be needed to make such a claim.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

On Windows:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

## Demo mode (no API keys required)

Demo mode runs the entire pipeline — collection → normalization →
scoring → reporting — using synthetic mock data. No external network
calls are made, and every generated file is clearly labeled as demo
data.

```bash
python main.py --input targets.csv --mode demo
```

Optional: limit how many companies from the CSV are processed:

```bash
python main.py --input targets.csv --mode demo --company-limit 5
```

## Real mode

Real mode uses the actual passive collectors (crt.sh + public DNS
always run; Shodan/Censys/VirusTotal run only if their API keys are
present in `.env`). Missing keys never cause a crash — the affected
collector is skipped with a `[WARN]` log line.

```bash
python main.py --input targets.csv --mode real
python main.py --input targets.csv --mode real --output-dir output --reports-dir reports
```

### API key setup

Edit `.env` (copied from `.env.example`):

```
SHODAN_API_KEY=your_key_here
CENSYS_API_ID=your_id_here
CENSYS_API_SECRET=your_secret_here
VIRUSTOTAL_API_KEY=your_key_here
```

You can supply any subset of these. crt.sh and DNS collection require
no credentials at all.

## Input format

`targets.csv`:

```csv
company_name,domain,country,industry,notes
Example Company,example.com,SI,Manufacturing,Potential managed IT lead
Another Company,another-example.com,SI,Healthcare,Potential cybersecurity assessment lead
```

## Output

```
output/
├── normalized_assets.json   # all deduplicated assets across all companies
├── findings.json            # all scored findings across all companies
├── company_scores.json      # per-company score + rating
└── run_summary.json         # run metadata: mode, counts, warnings

reports/
├── Example_Company_report.md          # human-readable Markdown report
├── Example_Company_ai_prompt.md       # structured JSON + instructions for an LLM
└── Example_Company_outreach_email.md  # conservative outreach email draft
```

### Scoring

Each finding carries a `score_impact`; a company's `total_score` is the
sum of its findings' impacts, capped at 100. Ratings:

| Score   | Rating         |
|---------|----------------|
| 0–30    | low            |
| 31–60   | medium         |
| 61–85   | high           |
| 86–100  | priority_lead  |

See `passive_osint/scoring.py` for the full, transparent rule table
(risky ports, remote-access products, legacy Microsoft surfaces,
interesting subdomain naming, DMARC/SPF gaps, certificate issues, and
public vulnerability index metadata).

## Configuration

`config.yaml` controls timeouts, rate-limit delays between requests,
the scoring cap, and outreach email sender details:

```yaml
reporting:
  sender_name: "Marko"
  sender_company: "Your IT Company"
  sender_email: "marko@example.com"
  include_outreach_email: true
```

## Testing

```bash
pytest
```

Covers: scoring for risky ports and weak/missing DMARC, deduplication
in the normalizer, and Markdown report structure.

## Safety boundaries (summary)

| Allowed                                   | Not allowed                              |
|--------------------------------------------|-------------------------------------------|
| crt.sh certificate transparency lookups    | Subdomain brute forcing                   |
| DNS resolution of already-known names      | Directory/file brute forcing              |
| Shodan indexed host/service search         | Shodan on-demand scans                    |
| Censys indexed host search                 | Censys live rescans                       |
| VirusTotal existing domain reports         | Uploading files/URLs to VirusTotal        |
| Reading public DNS (A/AAAA/MX/TXT/DMARC)   | Port scanning, fingerprinting, fuzzing    |
|                                             | Login attempts, brute forcing, exploits   |

## Troubleshooting

- **"Input CSV not found"** — check the `--input` path.
- **`[WARN] ... missing. Skipping ... collector.`** — expected behavior
  when an API key isn't set; the run continues without that source.
- **crt.sh returns odd/invalid JSON** — the collector retries and
  attempts a best-effort recovery; if it still fails, it logs an error
  and returns no data for that company rather than crashing the run.
- **Empty reports in demo mode** — make sure you're not accidentally
  passing `--mode real` without any API keys configured; use
  `--mode demo` to see the full pipeline with sample data.
