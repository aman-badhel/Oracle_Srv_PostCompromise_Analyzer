"""
Pull Oracle database server post-compromise data from Athena for one time window, find the intrusion set, and write
the dataset that the reports are built from.

The intrusion set is every Oracle database server that, in the window:
  - ran attacker activity under the Oracle database process (oracle.exe) that puts it in Tier 1, 2 or 3 (see classifier.py).

Note: unlike IIS, there is no dedicated runtime technique for oracle.exe child processes. This tool queries
runtime_activity_iceberg directly for processes whose parent is oracle.exe (depth 1 only). Grandchildren are
visible only when they raise a detection hit or a runtime technique of their own.

Steps:
  1. Pull every process started directly under oracle.exe.
  2. Classify the command lines, give each server a tier, and build the intrusion set.
  3. Pull every detection and protection hit and every runtime technique event on the intrusion set, and the licence of each intrusion-set customer.
     Detections that are evidence of the compromise, after it began, are added as activities (HIT_EVIDENCE).
  4. Write the dataset.

Usage (from any folder, Python 3.9+, standard library only):
  py analyze.py --hours 24
  py analyze.py --start 2026-12-10T15:00 --end 2026-12-11T15:00
Times are UTC. --hours N ends the window at the start of the current hour. Each run gets its own folder under
runs/. A rerun of the same window reuses the pulls already in its folder; --fresh pulls everything again.
--correlate adds a more aggressive step: it uses runtime technique events already pulled for the intrusion set
to link processes back via sophos_pid chains and scheduled task / service matches (correlate.py). It needs no new pull.

Output, in runs/<window>/dataset/:
  hosts.csv        one row per intrusion-set server: tier, why it is in the set, block, case, activity summary, and
                   whether the customer has the MDR service
  activity.csv     every attacker activity found, one row per command line and family. Detections after the
                   compromise began (HIT_EVIDENCE, CryptoGuard, AmsiGuard in oracle.exe) are rows too: a CryptoGuard hit
                   keeps the encrypting process's command line with depth 0; any other detection has no depth and
                   its text starts with "Sophos detected"
  descendants.csv  every process started under oracle.exe on the intrusion-set servers
  hits.csv         every detection and protection hit on the intrusion-set servers
  runtime_techniques.csv  every runtime technique event on the intrusion-set servers, except process_web_server_descendant.
                   VDL detections come as amsi_scan, amsi_scan_detection, file_scan and file_scan_detection; the VDL
                   detection itself (e.g. TTP/1124-A) is in the identity column
  correlated.csv   only with --correlate: the processes found by chaining sophos_pids or matching attacker-made
                   scheduled tasks / services, and what linked each one (see correlate.py)
  manifest.json    the window, the queries and the row count of every pull
"""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import classifier as C
import correlate

csv.field_size_limit(2**31 - 1)

HERE = Path(__file__).resolve().parent
EXE = HERE / "bin" / "GoXDRQuery.exe"
REGION_FILE = HERE / "bin" / "athena.json"
SQL = HERE / "sql"

ENTRY_PROCESS = "oracle.exe"  # the process whose children are tracked

# Every SQL file ends with this LIMIT. A region that returns this many rows may be cut short, so its window is
# split in two and pulled again, until every piece is under the limit.
ROW_LIMIT = 1_000_000
# Endpoint IDs per hits query. Athena accepts a query of up to 256 KB; 2,000 IDs are about 80 KB.
IDS_PER_QUERY = 2000
# A command run more often than this on one server is the application's own behaviour, and is ignored.
PERIODIC = 20
# A program seen at more customers than this is a known application, not a dropped payload.
RARE_SHA_CUSTOMERS = 2
# Recon commands this close together, on one server, count as hands-on-keyboard.
BURST_SECONDS = 600
BURST_DISTINCT = 3
CASE_SEVERITY = 6
# A process name seen by oracle.exe on this many or fewer customers across all regions is a hunting lead.
RARE_PROCESS_CUSTOMERS = 5
STAGING_EXE = re.compile(r"^[a-z]:\\(users\\public|programdata|perflogs|windows\\temp|windows\\tasks|\$recycle\.bin)\\([^\\]+\\)?[^\\]+\.(exe|dll|scr)$"
                         r"|\\appdata\\local\\temp\\[^\\]+\.(exe|scr)$")
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "bitsadmin.exe"}


class LoginExpired(Exception):
    pass


def log(msg):
    line = f"{datetime.now(timezone.utc):%H:%M:%S} {msg}"
    print(line, flush=True)
    if LOG_FILE:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")


LOG_FILE = None


# --------------------------------------------------------------------------------------------------
# Athena pulls through GoXDRQuery
# --------------------------------------------------------------------------------------------------
def regions():
    return [r["region"] for r in json.loads(REGION_FILE.read_text(encoding="utf-8"))]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S")


def goxdr(sql_path, start, end, region, out_dir, label=""):
    """Run one query for one region (or "all") and return {region: csv path or None}. Raises on any error."""
    out_dir.mkdir(parents=True, exist_ok=True)
    # GoXDRQuery writes to <working folder>/output/<folder>, so step out of "output" to land in out_dir.
    folder = "../" + out_dir.relative_to(HERE).as_posix()
    cmd = [str(EXE), "-athena", "-region", region, "-regionfile", str(REGION_FILE), "-startdate", iso(start),
           "-enddate", iso(end), "-noopen", "-querytimeout", "30", "-folder", folder, "-prefix", "q",
           "-query", str(sql_path)]
    lines = []
    total = len(regions()) if region == "all" else 1
    done_count = 0
    with open(out_dir / "goxdrquery.log", "w", encoding="utf-8") as lf, \
            subprocess.Popen(cmd, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding="utf-8", errors="replace") as proc:
        for line in proc.stdout:
            lines.append(line)
            lf.write(line)
            lf.flush()
            m = re.search(r"\[([a-z]{2}-[a-z]+-\d)\] Completed: (\d+) records", line) or \
                re.search(r"()Record Count: (\d+)", line) or \
                re.search(r"(?:\[([a-z]{2}-[a-z]+-\d)\] )?Query returned no data rows()", line)
            if m:
                done_count += 1
                log(f"  {label}: {m.group(1) or region} done, {int(m.group(2) or 0):,} rows ({done_count} of {total})")
    text = "".join(lines)
    if re.search(r"InvalidGrantException|refresh cached SSO token failed|token has expired", text):
        raise LoginExpired()
    errors = [l for l in text.splitlines() if re.search(r"\] Error|\[E\]|Error:", l)]
    if errors:
        raise RuntimeError(f"GoXDRQuery reported errors (log: {out_dir / 'goxdrquery.log'}):\n  " + "\n  ".join(errors[:8]))
    files = {}
    for p in out_dir.glob("q_*.csv"):
        m = re.match(r"q_(?:(.+)_)?\d{6}_\d{4}\.csv$", p.name)
        if m and m.group(1) != "aggregated":
            files[m.group(1) or region] = p
    wanted = regions() if region == "all" else [region]
    done = set(re.findall(r"\[([a-z]{2}-[a-z]+-\d)\] (?:Completed|Query completed)", text)) | set(files)
    missing = [r for r in wanted if r not in done and r not in files]
    if missing and region == "all":
        raise RuntimeError(f"No result from {', '.join(missing)} (log: {out_dir / 'goxdrquery.log'})")
    return {r: files.get(r) for r in wanted}


def count_rows(path):
    if path is None:
        return 0
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        return sum(1 for _ in csv.reader(f)) - 1


def pull(name, sql_path, start, end, raw_dir, fresh):
    """Pull one query for every region into raw_dir/<name>.csv (with a leading region column). Returns row counts."""
    merged = raw_dir / f"{name}.csv"
    counts_file = raw_dir / f"{name}.counts.json"
    sql_copy = raw_dir / f"{name}.sql"
    sql_text = Path(sql_path).read_text(encoding="utf-8")
    # A pull is reused only when it ran the same SQL: for the hits pulls, the same list of servers.
    if merged.exists() and counts_file.exists() and sql_copy.exists() and not fresh \
            and sql_copy.read_text(encoding="utf-8") == sql_text:
        log(f"{name}: reusing {merged.name}")
        return json.loads(counts_file.read_text(encoding="utf-8"))
    log(f"{name}: pulling all regions")
    work = raw_dir / name
    pieces = defaultdict(list)            # region -> [(start, end, csv path)]
    todo = [(r, start, end, p) for r, p in goxdr(sql_path, start, end, "all", work / "all", name).items()]
    while todo:
        region, s, e, path = todo.pop()
        n = count_rows(path)
        if n >= ROW_LIMIT:
            if e - s <= timedelta(minutes=10):
                raise RuntimeError(f"{name} {region}: {n:,} rows in under 10 minutes; raise the LIMIT in {sql_path.name}")
            mid = s + (e - s) / 2
            log(f"{name} {region}: {n:,} rows reached the limit; pulling {s:%d %H:%M} to {mid:%d %H:%M} and {mid:%d %H:%M} to {e:%d %H:%M} separately")
            for a, b in ((s, mid), (mid, e)):
                tag = f"{region}_{a:%Y%m%dT%H%M%S}"
                todo.append((region, a, b, goxdr(sql_path, a, b, region, work / tag, f"{name} {region} part")[region]))
        else:
            pieces[region].append((s, e, path))
    counts = {}
    header = None
    with open(merged, "w", encoding="utf-8", newline="") as fo:
        w = csv.writer(fo)
        for region in regions():
            seen, n = set(), 0
            # Rows on the boundary between two pieces of a split window come back twice; only then are repeats
            # dropped. Identical rows within one pull are real rows in the data lake and are kept.
            split = len(pieces.get(region, [])) > 1
            for _, _, path in sorted(pieces.get(region, []), key=lambda x: x[0]):
                if path is None:
                    continue
                with open(path, encoding="utf-8", errors="replace", newline="") as f:
                    rd = csv.reader(f)
                    h = next(rd, None)
                    if h is None:
                        continue
                    if header is None:
                        header = h
                        w.writerow(["region"] + h)
                    if h != header:
                        raise RuntimeError(f"{path} has different columns from the other regions")
                    for row in rd:
                        if split:
                            key = hashlib.sha1("\x1f".join(row).encode("utf-8", "replace")).digest()
                            if key in seen:
                                continue
                            seen.add(key)
                        w.writerow([region] + row)
                        n += 1
            counts[region] = n
    if header is None:
        merged.write_text("region\n", encoding="utf-8")
    counts_file.write_text(json.dumps(counts, indent=1), encoding="utf-8")
    sql_copy.write_text(sql_text, encoding="utf-8")
    log(f"{name}: {sum(counts.values()):,} rows (" + ", ".join(f"{r} {n:,}" for r, n in counts.items()) + ")")
    return counts


def read_csv(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        yield from csv.DictReader(f)


# --------------------------------------------------------------------------------------------------
# The intrusion set
# --------------------------------------------------------------------------------------------------
class Host:
    def __init__(self, customer, endpoint):
        self.customer, self.endpoint = customer, endpoint
        self.hostname = self.region = ""
        self.signals = []             # (family, time, normalised command, text shown, row details)
        self.campaigns = Counter()
        self.app_pools = Counter()
        self.set_rules = Counter()
        self.downloads = []           # (time, target path, normalised command)
        self.first_rule_hit = None
        self.tier = None


def epoch(text):
    if text and text.isdigit():
        return int(text)
    try:
        return int(datetime.fromisoformat((text or "").replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if t else ""


MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def report_prefix(run):
    """The day the run's window starts, as it starts the name of every report file: Dec14_ for a window that starts on 14 December (UTC)."""
    start = datetime.fromisoformat(json.loads((Path(run) / "dataset" / "manifest.json").read_text(encoding="utf-8"))["window_start_utc"])
    return f"{MONTHS[start.month - 1]}{start.day:02d}_"


def get_host(hosts, row):
    key = (row["customer_id"], row["endpoint_id"])
    h = hosts.get(key)
    if h is None:
        h = hosts[key] = Host(*key)
    h.hostname = h.hostname or row.get("hostname") or ""
    h.region = h.region or row.get("region") or ""
    return h


def build_set(desc_csv, total_rows=0):
    hosts = {}
    per_cmd = Counter()                      # (host, normalised command) -> runs, to spot the application's own commands
    sha_customers = defaultdict(set)
    staged = []                              # candidate dropped binaries, kept once their prevalence is known
    started = defaultdict(dict)              # host -> {lower-cased process path: (last time it started, its command line, details)}
    launched = defaultdict(list)             # host -> [(time, command text, command line, details)] for script hosts and loaders
    rows = 0
    began = datetime.now(timezone.utc)
    for row in read_csv(desc_csv):
        rows += 1
        if rows % 50_000 == 0:
            elapsed = (datetime.now(timezone.utc) - began).total_seconds()
            if total_rows:
                left = elapsed / rows * (total_rows - rows)
                log(f"  classified {rows:,} of {total_rows:,} oracle process rows ({rows / total_rows:.0%}), about {left / 60:.0f} min left")
            else:
                log(f"  classified {rows:,} oracle process rows")
        key = (row["customer_id"], row["endpoint_id"])
        sha = row.get("process_sha256") or ""
        if sha and len(sha_customers[sha]) <= RARE_SHA_CUSTOMERS:
            sha_customers[sha].add(row["customer_id"])
        t = epoch(row.get("time"))
        path = (row.get("process_path") or "").lower()
        cmd = row.get("process_command_line") or ""
        details = (row.get("depth") or "", row.get("process_name") or "", row.get("parent_process_name") or "", sha)
        if path and t and t >= started[key].get(path, (0,))[0]:
            started[key][path] = (t, cmd or row.get("process_path"), details)
        families, campaigns, targets, text = C.classify(cmd)
        pname = (row.get("process_name") or "").lower()
        # Command lines that may start a downloaded file later: kept only when they point at a staging folder.
        if (pname in C.LAUNCHERS and len(launched[key]) < 100 and len(text) < 2000
                and re.search(r"\\(temp|public|programdata|appdata|perflogs)\\[^\\\s]+\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi|jar)\b", text)):
            launched[key].append((t or 0, text, cmd, details))
        is_staged = (bool(STAGING_EXE.search(path)) and (row.get("parent_process_name") or "").lower() in SHELLS
                     and not C.benign(path))
        if not families and not is_staged:
            continue
        h = get_host(hosts, row)
        norm = C.normalise(cmd)
        per_cmd[(key, norm)] += 1
        for fam in families:
            h.signals.append((fam, t, norm, cmd, details))
        for target in targets:
            h.downloads.append((t, target, norm))
        for c in campaigns:
            h.campaigns[c] += 1
        if is_staged:
            staged.append((key, sha, t, norm, cmd or row.get("process_path"), details))
    log(f"  {rows:,} oracle process records read in total, {len(hosts):,} servers with attacker activity")

    for key, sha, t, norm, text, details in staged:
        if not sha or len(sha_customers[sha]) <= RARE_SHA_CUSTOMERS:
            hosts[key].signals.append(("dropped_binary", t, norm, text, details))

    # The application's own commands: anything run more than PERIODIC times on one server.
    for key, h in hosts.items():
        h.signals = [s for s in h.signals if per_cmd[(key, s[2])] <= PERIODIC]
        h.downloads = [d for d in h.downloads if per_cmd[(key, d[2])] <= PERIODIC]

    # A downloaded file that was started later on the same server: the payload ran.
    for key, h in hosts.items():
        for t, target, norm in h.downloads:
            name = C.basename(target)
            full = bool(re.match(r"^[a-z]:\\", target)) and "%" not in target
            run = None
            for p, (last, run_cmd, run_details) in started[key].items():
                if (p == target if full else C.basename(p) == name) and last >= (t or 0) - 60:
                    run = (last, run_cmd, run_details)
                    break
            if run is None:
                for lt, text, run_cmd, run_details in launched[key]:
                    if lt >= (t or 0) and name in text and C.runs_inline(text, name, 0):
                        run = (lt, run_cmd, run_details)
                        break
            if run is not None:
                h.signals.append(("payload_run", run[0], C.normalise(run[1]), run[1], run[2]))

    members = {}
    for key, h in hosts.items():
        add_recon_burst(h)
        h.tier = C.tier_of({s[0] for s in h.signals})
        if h.tier is not None:
            members[key] = h

    return members


def add_recon_burst(h):
    recon = sorted((t, norm) for fam, t, norm, _, _ in h.signals if fam in ("recon", "exploit_probe") and t)
    for i in range(len(recon)):
        window = {n for t, n in recon[i:] if t - recon[i][0] <= BURST_SECONDS}
        if len(window) >= BURST_DISTINCT:
            h.signals.append(("recon_burst", recon[i][0], "burst",
                              f"{len(window)} different recon commands within {BURST_SECONDS // 60} minutes", ("", "", "", "")))
            return


# --------------------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------------------
def sql_chunks(name, placeholder, ids, sql_dir):
    """Fill the ID list of sql/<name>.sql, IDS_PER_QUERY IDs per query, into sql_dir/<name>_1.sql, _2.sql and so on."""
    ids = sorted(ids)
    template = (SQL / f"{name}.sql").read_text(encoding="utf-8")
    marker = f"IN (<{placeholder}>)"
    assert template.count(marker) == 1, f"{name}.sql must contain {marker} once"
    paths = []
    for i in range(0, len(ids), IDS_PER_QUERY):
        chunk = ids[i:i + IDS_PER_QUERY]
        body = ",\n        ".join(f"'{e}'" for e in chunk if re.fullmatch(r"[0-9a-fA-F-]{36}", e))
        p = sql_dir / f"{name}_{i // IDS_PER_QUERY + 1}.sql"
        p.write_text(template.replace(marker, "IN (\n        " + body + "\n    )"), encoding="utf-8")
        paths.append(p)
    return paths



def mdr_customers(licence_csvs):
    """The customers whose detections carry the MDR licence (MTR) on at least one endpoint in the window."""
    return {row["customer_id"] for path in licence_csvs for row in read_csv(path) if row["licence"] == "MTR"}


# Detections and protections that are evidence of the Oracle compromise, read from the hits on the intrusion set:
# the detection name as a regular expression, and the activity it counts as. "linked" means a hit counts only when
# the process is oracle.exe, a process started under it, or a program in a staging folder. Every hit counts only
# after the compromise's first activity on that server.
HIT_EVIDENCE = [
    (r"^(Troj/WebShel|PHP/WebShel|Troj/PHPShel|Troj/Phpshl)", "webshell_placement", False),
    (r"^ATK/(GPotato|EfsPotato|PrintSpoo|SharpPot)-", "privilege_escalation_tool", False),
    (r"^ATK/Mimikatz-", "credential_dumping", False),
    (r"^ATK/Impacket-", "lateral_movement", False),
    (r"^ATK/Meter-", "c2_beacon", False),
    (r"^(Troj/Lockbit|Troj/Mallox|Mal/Ransom)-", "ransomware", False),
    (r"^Troj/KoiMiner-", "cryptomining", False),
    (r"^(CXmal/KillAV|AMSI/Bypass)-", "defense_evasion", False),
    (r"^(Mal/Generic|Mal/Emogen|Troj/Agent|Troj/Bckdr|Troj/PS|ML/PE)-", "payload_download", True),
]
HIT_EVIDENCE_RES = [(re.compile(rx), fam, linked) for rx, fam, linked in HIT_EVIDENCE]
# The tool each attack-tool detection names, so the report puts it in that tool's row.
TOOL_NAMES = {"ATK/GPotato": "GodPotato", "ATK/EfsPotato": "EfsPotato", "ATK/PrintSpoo": "PrintSpoofer",
              "ATK/Mimikatz": "Mimikatz", "ATK/Impacket": "Impacket", "ATK/Meter": "Meterpreter"}
# Defender's own folder is under ProgramData, but it is not a staging folder.
STAGING_PROCESS = re.compile(r"\\(windows\\temp|users\\public|programdata(?!\\microsoft\\)|perflogs|appdata\\local\\temp)\\", re.I)


def is_cryptoguard(row):
    """A hit from CryptoGuard, the anti-ransomware protection: its block, or the runtime detection it raises."""
    return (row.get("detection_name") == "CryptoGuard"
            or (row.get("ioc_detection_id") or "").upper().startswith("WIN-DET-IMPACT-HMPA-CRYPTOGUARD"))


def is_amsiguard_in_entry_process(row):
    """AmsiGuard blocked a script or .NET code inside oracle.exe itself, where an in-memory exploit runs without
    starting any child process."""
    return ((row.get("detection_name") == "AmsiGuard"
             or (row.get("ioc_detection_id") or "").upper().startswith("WIN-DET-EVADE-HMPA-AMSIGUARD"))
            and (row.get("process_name") or "").lower() == ENTRY_PROCESS)


def evidence_of(row):
    """The activity a hit is evidence of, with the text activity.csv shows for it and whether it needs a link to
    oracle.exe (see HIT_EVIDENCE), or None. A CryptoGuard hit keeps the command line of the process that encrypted
    files. Any other detection is shown as C.DETECTED followed by its name, the tool it names and the process."""
    process = row.get("process_name") or ""
    if is_cryptoguard(row):
        return "ransomware", row.get("cmdline") or row.get("process_path") or "", False
    if is_amsiguard_in_entry_process(row):
        return ("in_memory_code", f"{C.DETECTED}AmsiGuard: code blocked inside {process}", False)
    if row.get("query_name") != "sophos_detections_windows":
        return None
    name = row.get("detection_name") or ""
    for rx, fam, linked in HIT_EVIDENCE_RES:
        if rx.search(name):
            tool = TOOL_NAMES.get(name.rsplit("-", 1)[0])
            text = (f"{C.DETECTED}{name}" + (f" ({tool})" if tool else "")
                    + (f" in {process}" if process else " in a file scan"))
            return fam, text, linked
    return None


def add_hit_evidence(members, candidates, desc_csv, linked_pids=None):
    """Add the hits that are evidence of the Oracle compromise (evidence_of) to their servers as activities, and
    work out the servers' tiers again. Only hits after the compromise's first activity on the server count."""
    linked_needed = bool(linked_pids) or any(linked for rows in candidates.values() for _, _, _, linked in rows)
    oracle_pids = set()
    if linked_needed:
        for row in read_csv(desc_csv):
            if (row["customer_id"], row["endpoint_id"]) in candidates and row.get("sophos_pid"):
                oracle_pids.add(row["sophos_pid"])
        for pids in (linked_pids or {}).values():
            oracle_pids |= pids
    found = defaultdict(set)
    for key, rows in candidates.items():
        h = members[key]
        times = [s[1] for s in h.signals if s[1]] + ([h.first_rule_hit] if h.first_rule_hit else [])
        if not times:
            continue
        first = min(times)
        added = False
        for row, fam, text, linked in rows:
            t = epoch(row.get("ioc_time"))
            if not t or t < first or not text or C.benign(C.decode_payloads(text)):
                continue
            if linked and not ((row.get("process_name") or "").lower() == ENTRY_PROCESS
                               or row.get("sophos_pid") in oracle_pids
                               or STAGING_PROCESS.search(row.get("process_path") or "")):
                continue
            depth = "0" if fam == "ransomware" and not text.startswith(C.DETECTED) else ""
            details = (depth, row.get("process_name") or "", C.basename(row.get("parent_path") or ""), "")
            h.signals.append((fam, t, C.normalise(text), text, details))
            found[fam].add(key)
            added = True
        if added:
            h.tier = C.tier_of({s[0] for s in h.signals})
    return found


def write_dataset(members, desc_csv, hits_csvs, licence_csvs, out, tech_csvs=(), correlate_links=None, linked_pids=None):
    out.mkdir(parents=True, exist_ok=True)
    if correlate_links is not None:
        with open(out / "correlated.csv", "w", encoding="utf-8", newline="") as fo:
            w = csv.writer(fo)
            w.writerow(["customer_id", "endpoint_id", "hostname", "time_utc", "link", "via", "created_utc", "created_by",
                        "confidence", "depth", "sophos_pid", "parent_sophos_pid", "process_name", "parent_process_name",
                        "command_line", "families"])
            for l in sorted(correlate_links, key=lambda l: (l["customer_id"], l["endpoint_id"], l["time"])):
                w.writerow([l["customer_id"], l["endpoint_id"], l["hostname"], utc(l["time"]), l["link"], l["via"],
                            utc(l["created"]) if l["created"] else "", " ".join((l["created_by"] or "").split()), l["confidence"],
                            l["depth"], l["sophos_pid"], l["parent_sophos_pid"], l["process_name"], l["parent_process_name"],
                            " ".join(l["command_line"].split()), l["families"]])
    tech_rows = 0
    with open(out / "runtime_techniques.csv", "w", encoding="utf-8", newline="") as fo:
        w = None
        for path in tech_csvs:
            for row in read_csv(path):
                if (row["customer_id"], row["endpoint_id"]) not in members:
                    continue
                if w is None:
                    w = csv.DictWriter(fo, fieldnames=list(row.keys()))
                    w.writeheader()
                w.writerow(row)
                tech_rows += 1
    mdr = mdr_customers(licence_csvs)
    blocks, cases, max_sev = defaultdict(Counter), defaultdict(Counter), Counter()
    candidates = defaultdict(list)          # server -> [(hit, activity, text, needs a link to oracle.exe)]
    hit_rows = 0
    with open(out / "hits.csv", "w", encoding="utf-8", newline="") as fo:
        w = None
        for path in hits_csvs:
            for row in read_csv(path):
                key = (row["customer_id"], row["endpoint_id"])
                if key not in members:
                    continue
                if w is None:
                    w = csv.DictWriter(fo, fieldnames=list(row.keys()))
                    w.writeheader()
                w.writerow(row)
                hit_rows += 1
                name = row.get("detection_name") or row.get("ioc_detection_id") or "unknown"
                sev = int(row.get("ioc_severity") or 0)
                max_sev[key] = max(max_sev[key], sev)
                if row.get("query_name") == "sophos_detections_windows" and row.get("monitor_mode") == "0":
                    blocks[key][name] += 1
                if sev >= CASE_SEVERITY:
                    cases[key][name] += 1
                ev = evidence_of(row)
                if ev:
                    candidates[key].append((row, *ev))
    found = add_hit_evidence(members, candidates, desc_csv, linked_pids)
    log("  detections added as activities: " + (", ".join(f"{f} on {len(ks):,} servers" for f, ks in
                                                          sorted(found.items(), key=lambda kv: -len(kv[1]))) or "none"))

    fams_by_host = {}
    with open(out / "activity.csv", "w", encoding="utf-8", newline="") as fo:
        w = csv.writer(fo)
        w.writerow(["customer_id", "endpoint_id", "hostname", "time_utc", "family", "family_tier", "depth", "process_name",
                    "parent_process_name", "process_sha256", "command_line"])
        for key, h in members.items():
            seen = set()
            for fam, t, norm, text, (depth, pname, parent, sha) in sorted(h.signals, key=lambda s: s[1] or 0):
                if (fam, norm, text) in seen:
                    continue
                seen.add((fam, norm, text))
                w.writerow([h.customer, h.endpoint, h.hostname, utc(t), fam, C.TIER.get(fam) or "", depth, pname, parent, sha,
                            " ".join(text.split())])
            fams_by_host[key] = Counter(s[0] for s in h.signals)

    with open(out / "hosts.csv", "w", encoding="utf-8", newline="") as fo:
        w = csv.writer(fo)
        w.writerow(["customer_id", "endpoint_id", "hostname", "region", "tier", "tier_name", "tier_families", "all_families",
                    "in_set_because", "blocked", "block_rules", "case_created", "case_rules", "max_severity",
                    "first_activity_utc", "last_activity_utc", "app_pools", "campaigns", "mdr"])
        order = sorted(members.items(), key=lambda kv: (kv[1].tier, -len(fams_by_host[kv[0]]), kv[1].customer))
        for key, h in order:
            fams = fams_by_host[key]
            times = [s[1] for s in h.signals if s[1]]
            because = (["activity"] if any(C.TIER.get(f) for f in fams if f != "rule_hit") else []) + sorted(h.set_rules)
            w.writerow([h.customer, h.endpoint, h.hostname, h.region, h.tier, C.TIER_NAMES[h.tier],
                        ";".join(sorted(f for f in fams if C.TIER.get(f) == h.tier)),
                        ";".join(f for f, _ in fams.most_common()),
                        ";".join(because),
                        "yes" if blocks[key] else "no", ";".join(n for n, _ in blocks[key].most_common()),
                        "yes" if cases[key] else "no", ";".join(n for n, _ in cases[key].most_common()),
                        max_sev.get(key, ""), utc(min(times)) if times else "", utc(max(times)) if times else "",
                        ";".join(p for p, _ in h.app_pools.most_common()), ";".join(c for c, _ in h.campaigns.most_common()),
                        "yes" if h.customer in mdr else "no"])

    log("  hosts.csv, activity.csv and hits.csv written; copying the intrusion set's oracle process rows")
    desc_rows = read = 0
    with open(out / "descendants.csv", "w", encoding="utf-8", newline="") as fo:
        w = None
        for row in read_csv(desc_csv):
            read += 1
            if read % 200_000 == 0:
                log(f"  {read:,} oracle process rows checked")
            if (row["customer_id"], row["endpoint_id"]) not in members:
                continue
            if w is None:
                w = csv.DictWriter(fo, fieldnames=list(row.keys()))
                w.writeheader()
            w.writerow(row)
            desc_rows += 1
    return {"hits_rows": hit_rows, "descendant_rows": desc_rows, "runtime_technique_rows": tech_rows,
            "blocked": sum(1 for k in members if blocks[k]), "case_created": sum(1 for k in members if cases[k]),
            "mdr_customers": len({h.customer for h in members.values()} & mdr)}


# --------------------------------------------------------------------------------------------------
def _write_hunting_leads(raw_csv, out_dir):
    """Re-aggregate per-region oracle_rare_processes rows and write hunting_leads.csv to out_dir.

    Each region returns one aggregated row per process_name; here we sum counts across regions and
    keep only process names seen on RARE_PROCESS_CUSTOMERS or fewer distinct customers — these are
    the low-prevalence entries where oracle.exe spawning that process is unusual enough to investigate.
    """
    if not raw_csv.exists():
        return 0
    agg = {}  # process_name -> dict of running totals
    for row in read_csv(raw_csv):
        key = (row.get("process_name", "").lower(), row.get("company_name", ""), row.get("is_process_file_signed", ""))
        if key not in agg:
            agg[key] = {
                "process_name": row.get("process_name", ""),
                "company_name": row.get("company_name", ""),
                "is_process_file_signed": row.get("is_process_file_signed", ""),
                "event_count": 0,
                "customer_count": 0,
                "host_count": 0,
                "avg_ml_score": [],
                "avg_pua_score": [],
                "min_global_rep": [],
                "sample_cmdline": row.get("sample_cmdline", ""),
            }
        a = agg[key]
        a["event_count"] += int(row.get("event_count") or 0)
        a["customer_count"] += int(row.get("customer_count") or 0)
        a["host_count"] += int(row.get("host_count") or 0)
        try:
            a["avg_ml_score"].append(float(row["avg_ml_score"]))
        except (KeyError, ValueError, TypeError):
            pass
        try:
            a["avg_pua_score"].append(float(row["avg_pua_score"]))
        except (KeyError, ValueError, TypeError):
            pass
        try:
            a["min_global_rep"].append(int(row["min_global_rep"]))
        except (KeyError, ValueError, TypeError):
            pass
        if not a["sample_cmdline"] and row.get("sample_cmdline"):
            a["sample_cmdline"] = row["sample_cmdline"]

    leads = [a for a in agg.values() if a["customer_count"] <= RARE_PROCESS_CUSTOMERS]
    leads.sort(key=lambda a: (-(sum(a["avg_ml_score"]) / len(a["avg_ml_score"]) if a["avg_ml_score"] else 0), a["customer_count"]))

    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "hunting_leads.csv", "w", encoding="utf-8", newline="") as fo:
        w = csv.DictWriter(fo, fieldnames=["process_name", "company_name", "is_process_file_signed",
                                           "avg_ml_score", "avg_pua_score", "min_global_rep",
                                           "event_count", "customer_count", "host_count", "sample_cmdline"])
        w.writeheader()
        for a in leads:
            w.writerow({
                "process_name": a["process_name"],
                "company_name": a["company_name"],
                "is_process_file_signed": a["is_process_file_signed"],
                "avg_ml_score": round(sum(a["avg_ml_score"]) / len(a["avg_ml_score"]), 1) if a["avg_ml_score"] else "",
                "avg_pua_score": round(sum(a["avg_pua_score"]) / len(a["avg_pua_score"]), 1) if a["avg_pua_score"] else "",
                "min_global_rep": min(a["min_global_rep"]) if a["min_global_rep"] else "",
                "event_count": a["event_count"],
                "customer_count": a["customer_count"],
                "host_count": a["host_count"],
                "sample_cmdline": a["sample_cmdline"][:400],
            })
    return len(leads)


# --------------------------------------------------------------------------------------------------
def parse_window(args):
    fmt = "%Y-%m-%dT%H:%M"
    if args.start or args.end:
        if not (args.start and args.end):
            sys.exit("Give both --start and --end, or --hours.")
        start = datetime.strptime(args.start, fmt).replace(tzinfo=timezone.utc)
        end = datetime.strptime(args.end, fmt).replace(tzinfo=timezone.utc)
    else:
        end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        start = end - timedelta(hours=args.hours)
    if end <= start:
        sys.exit("The window ends before it starts.")
    return start, end


def main():
    global LOG_FILE
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hours", type=int, default=24, help="window length, ending at the start of this hour (default 24)")
    ap.add_argument("--start", help="window start, UTC, e.g. 2026-12-10T15:00")
    ap.add_argument("--end", help="window end, UTC, e.g. 2026-12-11T15:00")
    ap.add_argument("--correlate", action="store_true",
                    help="also link processes via sophos_pid chains and attacker-made scheduled tasks / services (correlate.py)")
    ap.add_argument("--fresh", action="store_true", help="pull again even if this window was pulled before")
    args = ap.parse_args()
    start, end = parse_window(args)

    run = HERE / "runs" / f"{start:%Y-%m-%dT%H%MZ}_{end:%Y-%m-%dT%H%MZ}"
    raw, data = run / "raw", run / "dataset"
    raw.mkdir(parents=True, exist_ok=True)
    LOG_FILE = run / "analyze.log"
    log(f"Oracle post-compromise analyzer; window {start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC; run folder {run}")

    try:
        counts = {}

        log("Step 1 of 4: pulling oracle.exe child processes (depth 1; no dedicated runtime technique)")
        counts["oracle_descendants"] = pull("oracle_descendants", SQL / "oracle_descendants_process_activity.sql", start, end, raw, args.fresh)

        log("Step 1b: pulling oracle process rarity aggregation for hunting leads")
        counts["oracle_rare_processes"] = pull("oracle_rare_processes", SQL / "oracle_rare_processes.sql", start, end, raw, args.fresh)
        n_leads = _write_hunting_leads(raw / "oracle_rare_processes.csv", data)
        log(f"Step 1b: {n_leads:,} rare process names (seen on <= {RARE_PROCESS_CUSTOMERS} customers) written to dataset/hunting_leads.csv")

        log("Step 2 of 4: classifying the oracle processes")
        members = build_set(raw / "oracle_descendants.csv", sum(counts["oracle_descendants"].values()))

        tiers = Counter(h.tier for h in members.values())
        log(f"Intrusion set: {len(members):,} servers (Tier 1 {tiers[1]:,}, Tier 2 {tiers[2]:,}, Tier 3 {tiers[3]:,})")

        sql_dir = run / "sql"
        sql_dir.mkdir(exist_ok=True)
        hits_csvs = []
        chunks = sql_chunks("intrusion_set_hits", "EndpointIds", {ep for _, ep in members}, sql_dir)
        log(f"Step 3 of 4: pulling every hit and runtime technique on the intrusion set ({len(chunks)} quer{'y' if len(chunks) == 1 else 'ies'} each) "
            f"and the customers' licences")
        for i, p in enumerate(chunks, 1):
            name = f"intrusion_set_hits_{i}"
            counts[name] = pull(name, p, start, end, raw, args.fresh)
            hits_csvs.append(raw / f"{name}.csv")
        tech_csvs = []
        for i, p in enumerate(sql_chunks("intrusion_set_techniques", "EndpointIds", {ep for _, ep in members}, sql_dir), 1):
            name = f"intrusion_set_techniques_{i}"
            counts[name] = pull(name, p, start, end, raw, args.fresh)
            tech_csvs.append(raw / f"{name}.csv")
        licence_csvs = []
        for i, p in enumerate(sql_chunks("customer_licences", "CustomerIds", {c for c, _ in members}, sql_dir), 1):
            name = f"customer_licences_{i}"
            counts[name] = pull(name, p, start, end, raw, args.fresh)
            licence_csvs.append(raw / f"{name}.csv")

        log("Step 4 of 4: writing the dataset")
        links = linked_pids = None
        if args.correlate:
            log("  correlating process chains via sophos_pid and scheduled task / service launches")
            links, linked_pids = correlate.correlate(members, raw / "oracle_descendants.csv", tech_csvs, read_csv, epoch, PERIODIC)
            for h in members.values():
                h.tier = C.tier_of({s[0] for s in h.signals}) or h.tier
            kinds = Counter(l["link"] for l in links)
            log(f"  correlated {len(links):,} processes on {len({(l['customer_id'], l['endpoint_id']) for l in links}):,} servers: "
                + (", ".join(f"{k} {n:,}" for k, n in kinds.most_common()) or "none"))
        stats = write_dataset(members, raw / "oracle_descendants.csv", hits_csvs, licence_csvs, data, tech_csvs, links, linked_pids)
        # CryptoGuard hits can raise a server's tier, so the tiers are counted again for the manifest.
        tiers = Counter(h.tier for h in members.values())
    except LoginExpired:
        sys.exit("The Athena login has expired. Run:  aws sso login --sso-session sophos   then run this script again.")

    manifest = {
        "window_start_utc": f"{start:%Y-%m-%d %H:%M}", "window_end_utc": f"{end:%Y-%m-%d %H:%M}",
        "window_filter": "ingestion time (ioc_created_at, ingestion_timestamp), not event time",
        "created_utc": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M}",
        "entry_process": ENTRY_PROCESS,
        "queries": {"oracle_descendants": "sql/oracle_descendants_process_activity.sql",
                    "oracle_rare_processes": "sql/oracle_rare_processes.sql",
                    "intrusion_set_hits": "sql/intrusion_set_hits.sql (one per 2,000 servers, filled in under runs/<window>/sql)",
                    "intrusion_set_techniques": "sql/intrusion_set_techniques.sql (one per 2,000 servers, filled in under runs/<window>/sql)",
                    "customer_licences": "sql/customer_licences.sql (one per 2,000 customers, filled in under runs/<window>/sql)"},
        "rows_per_region": counts,
        "intrusion_set": {"servers": len(members), "tier_1": tiers[1], "tier_2": tiers[2], "tier_3": tiers[3], **stats},
        "hunting_leads": {"rare_process_names": n_leads, "threshold_customers": RARE_PROCESS_CUSTOMERS},
        "settings": {"periodic_runs": PERIODIC, "rare_sha_customers": RARE_SHA_CUSTOMERS, "case_severity": CASE_SEVERITY,
                     "rare_process_customers": RARE_PROCESS_CUSTOMERS,
                     "correlate": args.correlate,
                     "recon_burst": f"{BURST_DISTINCT} different commands within {BURST_SECONDS // 60} minutes"},
    }
    (data / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log(f"Done: {data}")
    log(f"  {len(members):,} servers; {stats['blocked']:,} blocked, {stats['case_created']:,} with a case; "
        f"{stats['mdr_customers']:,} of {len({c for c, _ in members}):,} customers have MDR; "
        f"{stats['hits_rows']:,} hits, {stats['descendant_rows']:,} oracle process rows")


if __name__ == "__main__":
    main()
