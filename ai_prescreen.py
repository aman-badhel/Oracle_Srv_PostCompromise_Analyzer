"""
AI pre-screening: classify candidate endpoints using the full oracle.exe process chain.

The regex classifier (classifier.py) catches clear-cut attack patterns. This module handles
everything it misses: endpoints where oracle.exe spawned shells (cmd.exe, powershell.exe, etc.)
but no single command line matched a regex pattern. Claude sees the full attack chain:

  oracle.exe → cmd.exe → whoami.exe
  oracle.exe → cmd.exe → ipconfig.exe
  oracle.exe → cscript.exe → C:\\Windows\\Temp\\jwmi.vbs

Each candidate endpoint's full process tree (depth 1 + depth 2 children) is sent to Claude
in batches. Claude returns a structured classification: is this post-compromise? What tier?
What MITRE families?

Called from analyze.py Step 2b. Not a standalone script.
"""
import asyncio
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Shells spawned by oracle.exe that are worth collecting depth-2 children for
SHELL_PROCESSES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe",
    "mshta.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe",
}

# Processes that are always legitimate Oracle internals — skip endpoints where these are ALL that's present
ORACLE_INTERNAL = {
    "extproc.exe", "ctxhx.exe", "java.exe", "oradim.exe", "sqlplus.exe",
    "jssu.exe", "nborautil.exe", "nsrsbtcn.exe", "cohesity_sbt.exe",
    "rmanpluginmanager.exe", "conhost.exe",
}

BATCH_SIZE = 8  # endpoints per Claude request

SYSTEM_PROMPT = """You are a threat analyst classifying Oracle database server post-compromise activity.

This hunt targets CVE-2026-127507: a remote code execution vulnerability in Oracle Database that lets
unauthenticated attackers run OS commands as the oracle service account. Exploitation sends a crafted
request directly to the Oracle listener (default port 1521). No web shell and no SQL credentials are
needed. After exploitation, the attacker's code runs inside oracle.exe and spawns OS processes from it.

The classic post-exploitation chain is: oracle.exe -> cmd.exe -> whoami.exe / ipconfig / net / systeminfo.
More advanced attackers pivot to: oracle.exe -> powershell.exe -> (download and run payload).

You receive batches of Oracle servers. For each server you see:
- Depth-1 processes: direct oracle.exe children
- Depth-2 processes: children of those shells (cmd.exe, powershell.exe, cscript.exe, etc.)
- Each process shows: ML threat score (higher = more suspicious), signing status, username, run count

Classify each server as post-compromise attacker activity or legitimate Oracle/application behavior.

Tier definitions:
- Tier 1 (payload/impact): attacker ran a payload, went after credentials/secrets/data, ransomware, C2, lateral movement, exfiltration
- Tier 2 (foothold/evasion): persistence (schtasks /create, sc create, registry run keys), defense evasion, privilege escalation, tunnels, ingress tool transfer, scripts from staging folders
- Tier 3 (probe/recon): recon commands (whoami, ipconfig, systeminfo, netstat, nltest, tasklist, net user), exploit probes, internal discovery
- null (benign): normal Oracle/application behavior

Key signals that indicate CVE-2026-127507 post-exploitation:
- ANY recon commands at depth 2 (whoami, ipconfig, systeminfo, net user, tasklist, hostname, nltest)
- Scripts (.vbs, .js, .ps1, .bat, .hta) running from C:\\Windows\\Temp, Public, ProgramData
- Unsigned executables from non-Oracle paths with ML score >= 10
- schtasks /create or /run, sc create, net user /add, reg add Run key
- PowerShell with download commands (iex, irm, iwr, Invoke-WebRequest, DownloadString)
- Commands run only 1-3 times (attackers don't repeat; applications do)
- Certutil, bitsadmin, curl, wget downloading from public IPs or known hosting services
- Processes running as SYSTEM or with elevated integrity when Oracle normally runs as a service account

Key signals that indicate legitimate behavior:
- Commands run >20 times (repetitive = application, not attacker)
- Well-known Oracle tools: oradim, extproc, ctxhx, sqlplus, java, rmanpluginmanager, cohesity_sbt, nsrsbtcn
- Business-looking UNC share access with consistent file patterns (backup agents, monitoring)
- ctxhx.exe (Oracle Text full-text indexing) — very high volume, always benign
- Backup agent integrations (Veeam, NetBackup, Cohesity RMAN plugins)
- conhost.exe (console host, spawned automatically with cmd.exe)"""

CLASSIFY_FORMAT = {
    "type": "json_schema",
    "schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["servers"],
        "properties": {
            "servers": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["endpoint_id", "is_suspicious", "tier", "families", "reasoning"],
                    "properties": {
                        "endpoint_id": {"type": "string"},
                        "is_suspicious": {"type": "boolean"},
                        "tier": {"anyOf": [{"type": "integer", "minimum": 1, "maximum": 3}, {"type": "null"}]},
                        "families": {
                            "type": "array",
                            "items": {"type": "string",
                                      "enum": ["recon", "exploit_probe", "recon_burst", "internal_discovery",
                                               "payload_run", "dropped_binary", "payload_download",
                                               "credential_dumping", "secret_hunting", "cloud_credential_theft",
                                               "lateral_movement", "webshell_placement", "c2_beacon",
                                               "ransomware", "ransomware_staging", "exfiltration", "cryptomining",
                                               "persistence", "account_creation", "tunnel", "process_killing",
                                               "defense_evasion", "privilege_escalation_tool", "in_memory_code",
                                               "script_from_staging"]}
                        },
                        "reasoning": {"type": "string"}
                    }
                }
            }
        }
    }
}


def _process_line(row, count):
    """Format one process row as a compact digest line."""
    name = row.get("process_name", "")
    ml = row.get("ml_score", "?")
    signed = "signed" if row.get("is_process_file_signed") == "1" else "UNSIGNED"
    user = row.get("username", "")
    integrity = row.get("starting_integrity_level_name", "")
    cmd = (row.get("process_command_line") or "").strip()[:200]
    count_str = f", run {count}x" if count > 1 else ""
    return f"[{name}, {signed}, ml={ml}, user={user}, {integrity}{count_str}] {cmd}"


def build_server_digest(data, depth2_by_pid):
    """Build a compact multi-depth process tree digest for one endpoint."""
    endpoint_id = data["endpoint_id"]
    hostname = data.get("hostname", "")
    rows = data["rows"]

    # Count how many times each command line appears
    cmd_counts = Counter((r.get("process_command_line") or "").strip() for r in rows)

    seen_cmds = set()
    lines = [f"Server: {hostname} ({endpoint_id})"]
    lines.append("oracle.exe children (depth 1):")

    for row in rows:
        cmd = (row.get("process_command_line") or "").strip()
        if cmd in seen_cmds:
            continue
        seen_cmds.add(cmd)
        count = cmd_counts[cmd]
        lines.append(f"  {_process_line(row, count)}")

        # Add depth-2 children for this process
        pid = row.get("sophos_pid", "")
        children = depth2_by_pid.get(pid, [])
        if children:
            child_counts = Counter((c.get("process_command_line") or "").strip() for c in children)
            seen_child_cmds = set()
            for child in children:
                ccmd = (child.get("process_command_line") or "").strip()
                if ccmd in seen_child_cmds:
                    continue
                seen_child_cmds.add(ccmd)
                lines.append(f"    └─ {_process_line(child, child_counts[ccmd])}")

    return "\n".join(lines)


def build_batch_prompt(batch, depth2_by_pid):
    """Build the prompt for a batch of endpoints."""
    digests = [build_server_digest(ep, depth2_by_pid) for ep in batch]
    return ("Classify each Oracle server below as post-compromise attacker activity or legitimate behavior.\n\n"
            + "\n\n---\n\n".join(digests))


async def _screen_batch(batch, depth2_by_pid, model, effort, log_fn):
    """Send one batch to Claude and return (classifications, cost)."""
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

    prompt = build_batch_prompt(batch, depth2_by_pid)
    opts = ClaudeAgentOptions(
        model=model, effort=effort,
        system_prompt=SYSTEM_PROMPT,
        output_format=CLASSIFY_FORMAT,
        tools=[], setting_sources=[], cwd=str(HERE),
    )
    result = None
    async for m in query(prompt=prompt, options=opts):
        if isinstance(m, ResultMessage):
            result = m
    if result is None or result.is_error or result.structured_output is None:
        log_fn(f"  ai_prescreen: batch failed ({getattr(result, 'subtype', None)})")
        return [], 0.0
    cost = result.total_cost_usd or 0.0
    servers = result.structured_output.get("servers", [])
    suspicious = sum(1 for s in servers if s.get("is_suspicious"))
    log_fn(f"  ai_prescreen: {len(batch)} endpoints -> {suspicious} suspicious, ${cost:.2f}")
    return servers, cost


async def _screen_all(candidates, depth2_by_pid, model, effort, log_fn):
    """Run all batches in parallel and return {endpoint_id: classification}."""
    items = list(candidates.values())
    batches = [items[i:i + BATCH_SIZE] for i in range(0, len(items), BATCH_SIZE)]
    log_fn(f"  ai_prescreen: {len(candidates):,} candidates in {len(batches)} batch(es)")
    results = await asyncio.gather(*(_screen_batch(b, depth2_by_pid, model, effort, log_fn) for b in batches))
    classifications = {}
    total_cost = 0.0
    for servers, cost in results:
        total_cost += cost
        for srv in servers:
            if srv.get("is_suspicious") and srv.get("tier"):
                classifications[srv["endpoint_id"]] = srv
    return classifications, total_cost


def screen(candidates, depth2_rows, model="claude-sonnet-5-5", effort="low", log_fn=print):
    """
    Screen candidate endpoints with AI. Returns ({endpoint_id: classification}, total_cost).

    candidates:   {(customer_id, endpoint_id): {customer_id, endpoint_id, hostname, region, rows:[depth-1 rows]}}
    depth2_rows:  list of depth-2 process rows pulled via oracle_shell_children.sql
    """
    if not candidates:
        return {}, 0.0

    # Build depth-2 index early so we can use it for pre-filtering
    depth2_by_pid = defaultdict(list)
    for row in depth2_rows:
        pid = row.get("parent_sophos_pid", "")
        if pid:
            depth2_by_pid[pid].append(row)

    # Drop endpoints whose depth-1 rows are entirely Oracle internals
    filtered = {}
    for key, data in candidates.items():
        non_internal = [r for r in data["rows"]
                        if (r.get("process_name") or "").lower() not in ORACLE_INTERNAL]
        if non_internal:
            filtered[key] = {**data, "rows": non_internal}

    if not filtered:
        log_fn("  ai_prescreen: all candidates are Oracle-internal processes, skipping")
        return {}, 0.0

    # Drop endpoints with no depth-2 children where all depth-1 commands ran frequently (>20x).
    # These are almost certainly application behavior: oracle.exe spawning a shell 20+ times is
    # a scheduled job or health check, not an attacker probing. This avoids sending thousands of
    # benign endpoints to Claude.
    def _has_suspicious_volume(rows):
        from collections import Counter
        cmd_counts = Counter((r.get("process_command_line") or "").strip() for r in rows)
        return any(cnt <= 20 for cnt in cmd_counts.values())

    pre_filtered = {}
    for key, data in filtered.items():
        pids = [r.get("sophos_pid", "") for r in data["rows"]]
        has_children = any(pid and depth2_by_pid.get(pid) for pid in pids)
        if has_children or _has_suspicious_volume(data["rows"]):
            pre_filtered[key] = data

    skipped = len(filtered) - len(pre_filtered)
    if skipped:
        log_fn(f"  ai_prescreen: skipped {skipped:,} endpoints (all cmds ran >20x, no depth-2 children)")
    filtered = pre_filtered

    if not filtered:
        log_fn("  ai_prescreen: no candidates remain after volume pre-filter")
        return {}, 0.0

    log_fn(f"  ai_prescreen: {len(filtered):,} endpoints after filtering internals "
           f"({len(depth2_rows):,} depth-2 child rows)")

    classifications, cost = asyncio.run(_screen_all(filtered, depth2_by_pid, model, effort, log_fn))
    log_fn(f"  ai_prescreen: {len(classifications):,} additional suspicious endpoints, total ${cost:.2f}")
    return classifications, cost
