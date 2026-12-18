# Oracle Server Post-Compromise Analyzer

Finds every Oracle database server (`oracle.exe`) where attackers ran commands across all Sophos customer environments, classifies the attack severity, and produces gap analysis and management reports showing which servers were not blocked.

## Prerequisites

- Python 3.11+
- AWS SSO configured with the `sophos` session (`athena-hammer`, `athena-yul`, `athena-hnd`, `athena-bom`, `athena-syd` profiles)
- `ANTHROPIC_API_KEY` set in your environment

## Authentication

```bash
aws sso login --sso-session sophos
```

## Running

```bash
# 1. Pull data (last 24 hours)
py analyze.py --hours 24

# 2. Build Claude input
py evidence.py runs/<window>

# 3. AI enrichment
py ai_judge.py    runs/<window>
py ai_patterns.py runs/<window>

# 4. Build reports
py gap_report.py        runs/<window>
py command_report.py    runs/<window>
py impact_assessment.py runs/<window>
```

For a specific time window:

```bash
py analyze.py --start 2026-12-10T15:00 --end 2026-12-11T15:00
```

## Output

All reports land in `runs/<window>/reports/`:

| File | Description |
|---|---|
| `report.html` | Main Gap Analysis Report |
| `Gap Analysis Report - <day>.md` | Short management brief |
| `command_lines_summary.html` | What attackers did, with MITRE ATT&CK tagging |
| `impact_assessment.html` | Per-attack-type impact, guidance, and hunting tips |
| `no_block_endpoints.csv` | Unblocked servers for triage |
| `lsp_check.txt` | LSP query over unblocked servers |

## Useful flags

| Flag | Script | Effect |
|---|---|---|
| `--no-ai` | `gap_report.py` | Skip Claude validation step |
| `--correlate` | `analyze.py` | Extend intrusion set via process chains and scheduled tasks |
| `--fresh` | `analyze.py` | Force re-pull from Athena even if window was pulled before |
