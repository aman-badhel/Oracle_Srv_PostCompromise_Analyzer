"""
List every attacker command line seen on the intrusion set, across all customers, from a dataset written by analyze.py.

The gap analysis report covers the unblocked servers, after a summary of the whole intrusion set (servers attacked
and blocked, key findings, servers by attack stage). This report covers every intrusion-set server, blocked or not,
so you can see each command line with how many servers ran it and how many of those were blocked.

Usage:
  py command_report.py runs/2026-12-10T1500Z_2026-12-11T1500Z
  py command_report.py runs/2026-12-10T1500Z_2026-12-11T1500Z --judgments FILE

The judgement-based parts of the page (impact texts, what is stolen, what attackers can do next, the MITRE
techniques of each activity) come from a judgments file: FILE if given, else runs/<window>/judgments.json (written by
ai_judge.py). Everything else,
and every number, is computed here.

A command line here is one that the classifier matched to an evidence family (activity.csv). Command lines that
the classifier left out are not listed: routine commands a server ran more than 20 times, and the customer's own
software in BENIGN. A shell command ("cmd.exe /c X") and the process it starts ("X") count as one command line.

Blocked and case are decided per server, as in the gap analysis report: a server is blocked when it had a protection
hit in blocking mode (monitor_mode 0) from any rule in the window, or is listed in runs/<window>/lsp_blocked.txt; it
has a case when it had a hit of severity 6 or higher from any rule in the window.

Each command line is also given the MITRE ATT&CK techniques it shows (the judgments file's MITRE rules). The technique and tactic
names are read from mitre_names.json beside this script: the names the Behavior Engine rules use (MC.MITRETECH and
MC.MITRECATS in f_defines.lua).

Output, in runs/<window>/reports/. Every file name starts with the day the window ends (Dec14_ for a window that ends on 14 December, UTC); the names below leave it off.
  all_command_lines.csv       one row per command line run: one command line on one server, with its MITRE
                              techniques and whether the server was blocked and had a case
  command_lines_summary.html  a one-page summary for management: what attackers did, by activity, what is being
                              stolen and what attackers can do next, each with an example command line
"""
import csv
import base64
import html
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import analyze as A
import classifier as C
import gap_report as G

HERE = Path(__file__).resolve().parent
MITRE_NAMES = HERE / "mitre_names.json"

EXAMPLES_PER_ROW = 5
# How the page shows a command line: whole, except that each base64 blob keeps only its first BLOB_KEEP characters,
# and cut at CMD_CHARS. A blob is a run of 40 or more base64 characters with upper- and lowercase letters in it,
# standing on its own: not part of a longer word, file name, folder path or URL. So a hex hash, a path or a URL such
# as http://metadata.google.internal/computeMetadata/v1/instance is not one. all_command_lines.csv keeps every
# line whole.
CMD_CHARS = 300
BLOB_KEEP = 6
BLOB = re.compile(r"(?<![\w+/.\\:-])[A-Za-z0-9+/]{40,}={0,2}(?![\w+/.\\:-])")
LOOK_CHARS = 40       # two example lines that start with the same 40 characters are near-duplicates

# The judgement tables: the MITRE techniques each family shows, the impact texts, what each kind of stolen secret
# gives the attacker, what the attacker can do next and readable tool names. They are not written in this file:
# use_judgments() fills them in from the judgments.json that ai_judge.py writes into a run folder, laid out like
# judgments_reference.json.
MITRE, MITRE_RES, FAMILY_IMPACT, BEHAVIOUR_IMPACT = {}, {}, {}, {}
OBJECT_SENTENCES, STOLEN, CAPABILITIES = {}, [], []
# A recon burst, as analyze.py finds it: these families' lines, counted within this many seconds of the first.
BURST_FAMILIES, BURST_SECONDS = ("recon", "exploit_probe"), 600

# The activities from the most harmful to the least, within their tier. It orders the activity table.
HARM_ORDER = ["ransomware", "ransomware_staging", "exfiltration", "lateral_movement", "payload_run", "dropped_binary", "c2_beacon",
              "cryptomining", "credential_dumping", "cloud_credential_theft", "privilege_escalation_tool",
              "secret_hunting", "account_creation", "persistence", "webshell_placement", "in_memory_code", "tunnel", "defense_evasion",
              "process_killing",
              "script_from_staging", "payload_download", "internal_discovery", "exploit_probe", "recon_burst", "recon"]

# The "most interesting command lines" tables: how many Tier 1 and Tier 2 rows, and how many probing rows.
INTERESTING = 100
INTERESTING_PROBING = 30

# The tool or method a command line uses, the most specific first. A line's behaviour is its most harmful activity
# and the first of these it matches, so 100 rows show 100 different behaviours: one new user added with net user, not
# eight. A line that matches none is named by the first program it runs.
TOOLS = [(name, re.compile(rx)) for name, rx in [
    ("coin miner", r"xmrig|stratum\+tcp|supportxmr|minexmr|nanopool|\bpool\.\w"),
    ("cloud metadata service", r"169\.254\.169\.254|metadata\.google|metadata/identity"),
    ("LSASS dump", r"comsvcs.*minidump|procdump|lsass"),
    ("registry hive copy", r"\breg(\.exe)?\"?\s+save"),
    ("upload with curl", r"curl[^|&]*(-x\s+post|--data|--upload-file|\s-f\s+\"?\w+=@)"),
    ("potato or PrintSpoofer", r"potato|printspoofer|spoolfix|psn\.run|psp\.run"),
    ("SQL client", r"sqlcmd|\bosql\b"),
    ("domain query", r"\s/domain\b|nltest|dsquery|get-ad(user|group|computer)"),
    ("admin share", r"\bnet1?\s+use\b|\\\\[\w.-]+\\\w\$"),
    ("WMI on another machine", r"wmic\s+/node|invoke-wmimethod.*-computer"),
    ("PsExec", r"psexec"),
    ("new local user", r"\bnet1?\s+user\s+\S+\s+\S+.*/add"),
    ("admin group", r"localgroup\s+\"?(administrators|remote desktop users)"),
    ("backup deletion", r"vssadmin|wbadmin|bcdedit|shadowcopy"),
    ("Defender exclusion", r"add-mppreference|set-mppreference"),
    ("firewall rule", r"netsh\s+(adv)?firewall"),
    ("log clearing", r"wevtutil\s+cl|clear-eventlog"),
    ("scheduled task", r"schtasks|register-scheduledtask"),
    ("new service", r"\bsc(\.exe)?\s+create|new-service"),
    ("Run key", r"currentversion\\run"),
    ("tunnel or remote access", r"ngrok|frpc|chisel|cloudflared|plink|openssh|sshd|anydesk|rustdesk|pinggy"),
    ("web page write", r"\.(aspx|ashx|asmx|asp)\b"),
    ("archive", r"\b7z|rar\.exe|compress-archive|\btar\s+-?c"),
    ("bitsadmin", r"bitsadmin|start-bitstransfer"),
    ("certutil", r"c\W*e\W*r\W*t\W*u\W*t\W*i\W*l"),
    ("mshta", r"mshta"),
    ("msiexec", r"msiexec"),
    ("rundll32", r"rundll32"),
    ("regsvr32", r"regsvr32"),
    ("encoded PowerShell", r"-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{40,}"),
    ("PowerShell download-and-run", r"\biex\b|invoke-expression|downloadstring"),
    ("PowerShell download", r"downloadfile|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|webclient"),
    ("curl download", r"\bcurl"),
    ("script written with echo", r"echo\s+[a-z0-9+/=]{40,}"),
    ("config file read", r"web\.config|applicationhost\.config|machine\.config|appsettings"),
    ("secret search", r"findstr|select-string"),
    ("program in a staging folder", r"^\"?(c:\\windows\\temp|c:\\users\\[^\\]+\\appdata\\local\\temp|c:\\users\\public|c:/users/public|c:\\programdata|%temp%|%public%)"),
]]
TOOL_NAMES = {name for name, _ in TOOLS}

# What makes a command line stand out, each with the points it adds. Among a behaviour's lines, the one with the
# most points is shown.
PASSWORD = re.compile(r"((sqlcmd|osql|mysql)[^|&]*\s-p\s*\S|/user:\S+\s+\S|\bnet1?\s+user\s+\S+\s+\S+\s+/add|password\s*=\s*[^\s;\"'%]|pwd\s*=\s*[^\s;\"'%]|-password\s+\S)", re.I)
INTERNAL = re.compile(r"(\\\\[\w.-]+\\|(?<![\d.])(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(\.\d{1,3})?(?![\d.]))")
OBFUSCATED = re.compile(r"(-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{40,}|frombase64string|\w\"\"\w\"\"\w|-f\s*\[char\]|\^\w\^|\[char\]\d+\s*\+)", re.I)
SIGNALS = [  # (signal, points)
    ("No block", 20),
    ("No case either", 10),
    ("Password in clear text", 8),
    ("Reaches other machines", 8),
    ("Several steps in one line", 6),
    ("Obfuscated", 5),
    ("This line on one server only", 3),
    ("This line on 10+ servers", 3),
]

# What a command line works on: a named tool, a kind of secret, the data it sends out or the kind of file it fetches,
# the most specific first. It splits one activity done with one tool into finer behaviours: certutil fetching a DLL
# is not certutil fetching an installer. The sentence on what each target means is in the judgments file.
OBJECT_PATTERNS = [(name, re.compile(rx)) for name, rx in [
    ("GodPotato", r"godpotato"),
    ("PrintSpoofer", r"printspoofer|spoolfix"),
    ("JuicyPotato", r"juicypotato"),
    ("SweetPotato", r"sweetpotato"),
    ("EfsPotato", r"efspotato"),
    ("BadPotato", r"badpotato"),
    ("machine key", r"machinekey|validationkey|decryptionkey"),
    ("applicationHost.config", r"applicationhost\.config"),
    ("web.config", r"web\.config"),
    ("cloud credentials", r"\.aws|gcloud|azure|application_default_credentials|\.kube|169\.254\.169\.254"),
    ("connection strings", r"connectionstring"),
    ("SSH keys", r"\.ssh\b|id_rsa|id_ed25519"),
    ("database dump", r"\.sql\b|\.bak\b|\.mdf\b|sqlcmd|mysqldump"),
    ("archive", r"\.(zip|7z|rar|tar|gz)\b|compress-archive"),
    ("tool output", r"\.(err|out|json|progress)\b"),
    ("DLL", r"\.dll\b"),
    ("installer", r"\.msi\b"),
    ("HTML application", r"\.hta\b"),
    ("PowerShell script", r"\.ps1\b"),
    ("batch script", r"\.(bat|cmd)\b"),
    ("VBScript or JScript", r"\.(vbs|js)\b"),
    ("file disguised as an image or text", r"https?://\S+\.(png|jpg|jpeg|gif|txt|dat|ico)\b"),
    ("program", r"\.exe\b"),
    ("script in memory", r"\biex\b|invoke-expression|downloadstring"),
]]


def object_of(text):
    """What a command line works on: the name of the first entry of OBJECT_PATTERNS it matches and that target's
    sentence from the judgments file, else Nones."""
    core = core_of(text)
    for name, rx in OBJECT_PATTERNS:
        if rx.search(core):
            return name, OBJECT_SENTENCES.get(name)
    return None, None


def behaviour_impact(family, tool, sentence=None):
    """What a behaviour did and what the attacker can do next, then what its target means."""
    text = BEHAVIOUR_IMPACT.get((family, tool)) or FAMILY_IMPACT.get(family, "")
    return f"{text} {sentence}" if sentence else text


# The parts of an attack the activity and interesting-lines tables are split by, in the order of an attack: getting
# code onto the server, keeping that access, getting more rights, getting past the protection, reaching other
# machines, then what the attacker does with the access. Each has a heading, a line saying what it covers and its
# activities.
ATTACK_STAGES = [
    ("Getting in",
     "Getting the attacker's code onto the server and running it: downloads, staged scripts, payloads, command-and-control and web shell / OS command injection.",
     ["payload_download", "script_from_staging", "payload_run", "dropped_binary", "c2_beacon", "webshell_placement", "in_memory_code"]),
    ("Maintaining access",
     "Making sure the attacker can come back: scheduled tasks, services, Run keys, new accounts, tunnels and other "
     "ways back in.",
     ["persistence", "account_creation", "tunnel"]),
    ("Escalating privileges",
     "Going from the Oracle database server's limited account to full control of the server, with potato and PrintSpoofer tools "
     "and the like.",
     ["privilege_escalation_tool"]),
    ("Evading defenses",
     "Getting past the protection on the server: turning off or blinding the antivirus, opening the firewall and "
     "clearing the event logs.",
     ["defense_evasion", "process_killing"]),
    ("Moving laterally",
     "Reaching other machines on the network from the Oracle database server: PsExec and remote services, admin shares, remote "
     "scheduled tasks, WMI, WinRM and remote desktop.",
     ["lateral_movement"]),
    ("Using the access",
     "What the attacker does once in: stolen credentials and secrets, data, coins and ransom.",
     ["credential_dumping", "secret_hunting", "cloud_credential_theft", "exfiltration", "cryptomining",
      "ransomware_staging", "ransomware"]),
]

# The activities shown as one row per kind in What attackers did, the kind being the line's main MITRE technique
# (main_technique), such as a scheduled task, a Run key or a service for persistence. The others keep one row each.
SPLIT_BY_KIND = {"persistence", "lateral_movement", "defense_evasion"}

# What each kind of a split activity matches, shown under its name in place of the activity's own description. Each
# says what the classifier pattern and the MITRE rule of that kind find, in the words of the command lines.
KIND_NOTES = {
    ("persistence", "T1053.005"): "Creates a scheduled task (schtasks /create or Register-ScheduledTask) that points at "
                                  "a staging folder: ProgramData, Public, Temp or AppData.",
    ("persistence", "T1543.003"): "Creates a Windows service (sc create or New-Service) that points at a staging "
                                  "folder: ProgramData, Public, Temp or AppData.",
    ("persistence", "T1547.001"): "Sets a value under a CurrentVersion\\Run registry key (reg ... /v), so a program "
                                  "starts at every logon.",
    ("defense_evasion", "T1562.001"): "Adds Microsoft Defender exclusions (Add-MpPreference), or turns Defender "
                                      "features off or adds exclusions with Set-MpPreference; or Sophos detected an "
                                      "AMSI bypass or an antivirus killer.",
    ("defense_evasion", "T1562.004"): "Changes the Windows firewall with netsh advfirewall: turns it off or adds a "
                                      "rule.",
    ("defense_evasion", "T1070.001"): "Clears Windows event logs (wevtutil cl, Clear-EventLog).",
    ("lateral_movement", "T1569.002"): "Names PsExec or PAExec, or controls a service on another machine "
                                       "(sc \\\\machine).",
    ("lateral_movement", "T1047"): "Runs a command on another machine through WMI (wmic /node, Invoke-WmiMethod "
                                   "-ComputerName, wmiexec).",
    ("lateral_movement", "T1021.006"): "Runs commands on another machine through PowerShell remoting or WinRM "
                                       "(Invoke-Command, Enter-PSSession, New-PSSession, winrs).",
    ("lateral_movement", "T1021.002"): "Connects to another machine's C$ or ADMIN$ admin share (net use), or copies "
                                       "files to it.",
    ("lateral_movement", "T1021.001"): "Opens a remote desktop session to another machine (mstsc /v).",
    ("lateral_movement", "T1053.005"): "Creates, runs or queries a scheduled task on another machine (schtasks /s).",
    ("lateral_movement", "T1021"): "Reaches another machine with a remote-execution tool such as Impacket or "
                                   "CrackMapExec, or Sophos detected one.",
}

# The impact of a kind whose activity's impact (FAMILY_IMPACT) does not fit it.
KIND_IMPACT = {
    ("defense_evasion", "T1562.001"): "Defender skips the attacker's files and folders, or parts of it are off. "
                                      "Their tools can run with no block and no alert.",
    ("defense_evasion", "T1562.004"): "The firewall lets in connections it blocked before, such as remote logins. The "
                                      "attacker can reach the server directly on the opened ports.",
    ("defense_evasion", "T1070.001"): "The event logs are wiped. What the attacker did before is harder to trace.",
}

# The activities whose lines all share one MITRE technique, split into rows by how the line works. Each row is (name,
# tools, what it matches, impact, tactic). Tools are (tool name, pattern): a line goes to the first row with a tool
# pattern it matches, or to the last row when it matches none, and the row's name is followed by the names of the
# tools seen in its lines, such as "Print Spooler Abuse (PrintSpoofer)". A tool name of None is matched but not
# shown. An impact or tactic of None means the activity's own. A row with no lines is not shown.
CHECK_IMPACT = ("The attacker checked whether the oracle.exe account can be turned into SYSTEM. A yes usually comes "
                "just before one of these tools is run.")
SPLIT_BY_TOOL = {
    "privilege_escalation_tool": [
        ("DCOM Abuse", [("GodPotato", r"godpotato|gpotato"), ("JuicyPotato", r"juicypotato"), ("RoguePotato", r"roguepotato")],
         "Runs a tool that tricks a DCOM service running as SYSTEM into connecting to it, and takes its SYSTEM token. "
         "Or Sophos detected one (ATK/GPotato).", None, None),
        ("Print Spooler Abuse", [("PrintSpoofer", r"printspoo"), ("BadPotato", r"badpotato")],
         "Runs a tool that makes the print spooler service connect to the attacker's named pipe, and takes its SYSTEM "
         "token. Or Sophos detected one (ATK/PrintSpoo). Turning off the Print Spooler service on the Oracle database server stops "
         "this method.", None, None),
        ("EFS Abuse", [("EfsPotato", r"efspotato")],
         "Runs a tool that makes the Windows file-encryption (EFS) service connect to the attacker's named pipe, and "
         "takes its SYSTEM token. Or Sophos detected one (ATK/EfsPotato).", None, None),
        ("Several Methods", [("SweetPotato", r"sweetpotato")],
         "Runs a tool that tries DCOM, the print spooler and EFS in turn until one gives it a SYSTEM token.", None, None),
        ("Privilege Check", [(None, r"seimpersonate")], "Checks whether the account holds SeImpersonatePrivilege, the "
         "right all these tools need (whoami /priv | findstr SeImpersonate). No tool was run.", CHECK_IMPACT,
         "discovery"),
        ("Other Potato Tool", [], "Sophos detected a potato tool that names none of the rows above (such as "
         "ATK/SharpPot).", None, None),
    ],
}

# The Tier 3 activities no attack stage names, shown before the stages: heading and the line saying what it covers.
PROBING = ("Probing and recon", "Testing the server and looking around it, with no foothold seen yet: exploit probes, "
           "discovery commands and bursts of recon.")

ENCODED = re.compile(r"-e(nc(odedcommand)?)?\s+([a-z0-9+/=]{40,})", re.I)
# A piece of a base64 script that a web shell writes out with echo, to put the script together on the server.
ECHOED = re.compile(r"\becho\s+([a-z0-9+/]{40,}={0,2})", re.I)


def use_judgments(j):
    """Fill in the judgement tables from the contents of a judgments file. Evidence is a list of {families, pattern}:
    a command line is evidence when it has one of the families (null: any family) and matches the pattern (null: any
    line of those families). MITRE rules are {pattern, technique, tactic}; a family's rule with a null pattern is its
    default, used when no other rule matches. Tactics are the tactic keys in mitre_names.json."""
    global MITRE, MITRE_RES, FAMILY_IMPACT, BEHAVIOUR_IMPACT
    global OBJECT_SENTENCES, STOLEN, CAPABILITIES
    pairs = lambda ps: [(set(e["families"]) if e["families"] is not None else None, e["pattern"]) for e in ps]
    MITRE = {f: [(r["pattern"], r["technique"], r["tactic"]) for r in rules] for f, rules in j["mitre"].items()}
    # A recon burst is a run of ordinary recon commands, so it shows the techniques of recon.
    MITRE["recon_burst"] = MITRE.get("recon", [])
    MITRE_RES = {f: [(re.compile(p) if p else None, t, tac) for p, t, tac in rules] for f, rules in MITRE.items()}
    FAMILY_IMPACT = dict(j["family_impact"])
    BEHAVIOUR_IMPACT = {(b["family"], b["tool"]): b["text"] for b in j["behaviour_impact"]}
    OBJECT_SENTENCES = dict(j["object_sentences"])
    STOLEN = [(e["name"], e["gives"], pairs(e["evidence"])) for e in j["stolen"]]
    CAPABILITIES = [(e["name"], e["does"], e["evidence_text"], pairs(e["evidence"])) for e in j["capabilities"]]


def load_judgments(path):
    """Read a judgments file and use it."""
    j = json.loads(Path(path).read_text(encoding="utf-8"))
    use_judgments(j)
    return j


def harm_rank(family):
    """Where an activity sits in HARM_ORDER; one not listed comes after all the others."""
    return HARM_ORDER.index(family) if family in HARM_ORDER else len(HARM_ORDER)


def mitre_names():
    """Technique names {id: name} and tactic names {key: (TA id, name)} from mitre_names.json."""
    names = json.loads(MITRE_NAMES.read_text(encoding="utf-8"))
    tactics = {k: (t["id"], t["name"]) for k, t in names["tactics"].items()}
    techniques = names["techniques"]
    # Every technique and tactic used above must have a name, or the tables would show a bare ID.
    used = {(t, tac) for rules in MITRE.values() for _, t, tac in rules}
    missing = sorted({t for t, _ in used if t not in techniques} | {tac for _, tac in used if tac not in tactics})
    if missing:
        sys.exit(f"Not in {MITRE_NAMES.name}: {', '.join(missing)}. Add them there.")
    return techniques, tactics


def techniques_of(family, text):
    """The (technique, tactic) pairs one activity row shows."""
    rules = MITRE_RES.get(family)
    if not rules:
        return set()
    found = {(t, tac) for rx, t, tac in rules if rx and rx.search(text)}
    return found or {(t, tac) for rx, t, tac in rules if rx is None}


def main_technique(family, text):
    """The one technique that says what a line of an activity does: the first of the activity's MITRE rules whose
    pattern matches the line, else its rule with no pattern."""
    rules = MITRE_RES.get(family, [])
    return (next((t for rx, t, _ in rules if rx and rx.search(text)), None)
            or next((t for rx, t, _ in rules if rx is None), None))


def collect(dataset, run):
    """Every distinct command line: the servers that ran it, its families and techniques, when, at what depth."""
    hosts = {(h["customer_id"], h["endpoint_id"]): h for h in G.read_csv(dataset / "hosts.csv")}
    lsp_blocked = G.read_lsp_blocked(run)
    for h in hosts.values():
        h["machine_id"] = h["endpoint_id"].replace("-", "")
        # Servers that LSP shows as blocked count as blocked, as in the gap analysis report.
        if h["machine_id"] in lsp_blocked and h["blocked"] == "no":
            h["blocked"], h["block_rules"] = "yes", "LSP"

    commands = defaultdict(lambda: {"servers": {}, "families": set(), "mitre": set(), "forms": defaultdict(int),
                                    "depths": set(), "first": "9999", "last": "", "burst": set(),
                                    # The same, for each server that ran the line: its forms, depths and times there.
                                    "on": defaultdict(lambda: {"forms": defaultdict(int), "depths": set(), "times": []})})
    rows = list(G.read_csv(dataset / "activity.csv"))
    # A recon burst row holds no command line, only the server and the time the burst started. The lines that made
    # it up are the recon and exploit probe lines that server ran in the next BURST_SECONDS, as analyze.py counts them.
    bursts = {(r["customer_id"], r["endpoint_id"]): datetime.fromisoformat(r["time_utc"])
              for r in rows if r["family"] == "recon_burst"}
    for r in rows:
        key = (r["customer_id"], r["endpoint_id"])
        detection = G.is_detection(r)
        if key not in hosts or not (G.is_command(r) or detection):
            continue
        text = G.summary_key(r["command_line"])
        c = commands[text]
        c["servers"][key] = hosts[key]
        c["families"].add(r["family"])
        # A detection (G.is_detection) shows in the activity rows and their examples, never in the command-line
        # tables or the CSV.
        c["detection"] = detection
        for tech in techniques_of(r["family"], text):
            c["mitre"].add(tech)
        c["forms"][r["command_line"]] += 1
        on = c["on"][key]
        on["forms"][r["command_line"]] += 1
        if r["depth"]:
            on["depths"].add(int(r["depth"]))
        on["times"].append(r["time_utc"])
        if key in bursts and r["family"] in BURST_FAMILIES and r["time_utc"]:
            if 0 <= (datetime.fromisoformat(r["time_utc"]) - bursts[key]).total_seconds() <= BURST_SECONDS:
                c["burst"].add(key)
        if r["depth"]:
            c["depths"].add(int(r["depth"]))
        c["first"] = min(c["first"], r["time_utc"])
        c["last"] = max(c["last"], r["time_utc"])

    for key, c in commands.items():
        # Show the form the web shell sent: the longest one, which keeps the cmd.exe /c prefix.
        c["shown"] = max(c["forms"], key=lambda s: (len(s.strip()), c["forms"][s])).strip()
        c["families"] = sorted(c["families"], key=G.tier_key)
        # A command line takes the tier of its most serious family; plain recon has no tier.
        c["tier"] = C.TIER.get(c["families"][0])
        # kit_note is set only when the line belongs to one of the known attack kits in gap_report.PATTERNS; the
        # technique tables describe a pattern by it.
        c["pattern"], c["kit_note"] = G.pattern_of(key)
        c["note"] = G.describe_command(key, set(c["families"]))
        servers = c["servers"].values()
        c["customers"] = {h["customer_id"] for h in servers}
        c["blocked"] = {k for k, h in c["servers"].items() if h["blocked"] == "yes"}
        c["case"] = sum(1 for h in servers if h["case_created"] == "yes")
    order = lambda kv: (kv[1]["tier"] or 9, -len(kv[1]["servers"]), -len(kv[1]["customers"]), kv[0])
    return hosts, sorted(commands.items(), key=order)


def write_csv(commands, techniques, tactics, path):
    """One row per command line run: one command line on one server. Rows of the same command line are together,
    most widely seen first, and within them the servers that were not blocked come first."""
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["customer_id", "machine_id", "mdr", "hostname", "server_tier", "command_tier", "families", "mitre",
                    "server_blocked", "server_block_rules", "server_case_created", "first_seen_utc", "last_seen_utc", "times_seen",
                    "depth", "servers_running_this_line", "pattern", "what_it_does", "command_line"])
        for _, c in commands:
            if c["detection"]:
                continue
            mitre = "; ".join(f"{t} {techniques[t]} ({tactics[tac][1]})" for t, tac in sorted(c["mitre"]))
            for k in sorted(c["servers"], key=lambda k: (k in c["blocked"], c["servers"][k]["hostname"].lower())):
                h, on = c["servers"][k], c["on"][k]
                # The form this server ran: the longest, which keeps the cmd.exe /c prefix. A run that matches two
                # activity families has two activity rows at the same time, so times_seen counts distinct times.
                shown = max(on["forms"], key=lambda s: (len(s.strip()), on["forms"][s])).strip()
                w.writerow([h["customer_id"], h["machine_id"], h.get("mdr", ""), h["hostname"], h["tier"], c["tier"] or "",
                            ", ".join(c["families"]), mitre, h["blocked"], h["block_rules"].replace(";", ", "),
                            h["case_created"], min(on["times"])[:16],
                            max(on["times"])[:16], len(set(on["times"])), ", ".join(map(str, sorted(on["depths"]))),
                            len(c["servers"]), c["pattern"], c["note"], shown])


def pct(part, whole):
    return f"{round(100 * part / whole)}%" if whole else "-"


def servers_of(group):
    """The servers that ran at least one command line of a group."""
    return list({k: h for c in group for k, h in c["servers"].items()}.values())


def shorten(text):
    """A command line as the page shows it: each base64 blob cut to its first BLOB_KEEP characters and "…", then the
    whole line cut at CMD_CHARS."""
    def blob(m):
        b = m.group(0)
        return b[:BLOB_KEEP] + "…" if re.search("[A-Z]", b) and re.search("[a-z]", b) else b
    text = BLOB.sub(blob, text)
    return text if len(text) <= CMD_CHARS else text[:CMD_CHARS] + " …"


def look(text):
    """How a command line starts, with its folder paths, quotes and numbers taken out, a leading cmd /c dropped, net1
    read as net, a program named twice kept once and everything after an encoded blob ignored. Two lines that start the same are
    near-duplicates, such as one upload command with a different file name or address each time, or one echo of a
    different encoded script."""
    text = re.sub(r"[a-z]:\\[^\s\"']*\\", "", text.lower()).replace('"', "")
    text = re.sub(r"^(cmd(\.exe)?\s+(/[a-z]+(:\w+)?\s+)+\(?)+", "", text)
    # net1 is the program net hands its work to: "net1 user" and "net user" are the same command.
    text = re.sub(r"^net1\b", "net", text)
    # An encoded blob ends the comparison: what follows it is where the blob is written, which changes each time.
    text = re.sub(r"[a-z0-9+/=]{20,}", "§", text)
    text = text[:text.index("§") + 1] if "§" in text else text
    text = C.SPACE.sub(" ", C.NUM.sub("#", text)).strip()
    return re.sub(r"^(\S+) \1\b", r"\1", text)[:LOOK_CHARS]


def pick_examples(group, n=EXAMPLES_PER_ROW):
    """Up to n example command lines for a row, each from a server that no earlier example came from and none a
    near-duplicate of another. The row's most widespread patterns go first, one example each; if that gives fewer
    than n, the other command lines fill in. Within a pattern, a short line beats a long script that does many
    things: the server count is divided by a penalty that grows by one for every 500 characters."""
    score = lambda c: (len(c["servers"]) / (1 + len(c["shown"]) / 500), len(c["servers"]), c["shown"])
    by_pattern = defaultdict(list)
    for c in group:
        by_pattern[c["pattern"]].append(c)
    ranked = sorted(by_pattern.values(), key=lambda m: (-len(servers_of(m)), m[0]["pattern"]))
    first = [max(m, key=score) for m in ranked]
    rest = sorted((c for m in ranked for c in m), key=score, reverse=True)
    used, seen, out = set(), set(), []
    for c in first + rest:
        new = sorted(set(c["servers"]) - used)
        if not new or look(c["shown"]) in seen:
            continue
        used.add(new[0])
        seen.add(look(c["shown"]))
        out.append(c)
        if len(out) == n:
            break
    return "".join(f"<code class='ex'>{html.escape(shorten(c['shown']))}</code>" for c in out)


# What a web shell wraps around the attacker's own command: a cmd.exe /c with its switches and a bracket, a marker it
# echoes to find the output, a code page switch, or the deletion of its old output files.
WRAPPER = re.compile(r"""^\s*(
    \"?([a-z]:\\[^\s"]*\\)?cmd(\.exe)?\"?(\s+/[a-z](:\w+)?)+\s*\(?
  | echo\s+[\w:=#-]+\s*&+
  | chcp\s+\d+\s*>\s*nul\s*&+
  | del\s+(/[a-z]\s+)*\S+(\s+2?>\s*nul)?\s*&+
  | \(\s*>+\s*"?\S+"?\s*
  | \(
  | /c\s+
  | cd\s+/d\s+\S+\s*&+
)""", re.X)


def core_of(text):
    """A command line, lowercased, without the wrapping a web shell adds around the attacker's own command."""
    low = text.lower().strip()
    while True:
        cut = WRAPPER.sub("", low, count=1).strip()
        if cut == low:
            return low
        low = cut


def tool_of(text):
    """The tool or method a command line uses: the first entry of TOOLS it matches, else the first program it runs."""
    core = core_of(text)
    for name, rx in TOOLS:
        if rx.search(core):
            return name
    first = core.split()
    name = re.sub(r"^.*[\\/]|[\"()]|\.exe$", "", first[0]) if first else ""
    # A first word that is not a program name (a stray number, a symbol) names the line "other".
    return {"net1": "net"}.get(name, name) if re.fullmatch(r"[a-z][a-z0-9_.-]*", name) else "other"


def interesting(commands, tiers=(1, 2), limit=INTERESTING):
    """The most interesting command lines of the given tiers, one for each different behaviour, at most limit rows. A
    line with an activity of a more harmful tier belongs to that tier's rows, not these.

    A line's behaviour is its most harmful activity, the tool it uses (tool_of) and what it works on (object_of).
    Each behaviour is shown by its strongest line: the one with the most points from SIGNALS, where the signals for
    blocks and cases count the share of the line's servers they apply to. A behaviour's prevalence is every server
    that ran any of its lines. Every activity-and-tool pair gets a row first, by its most widespread target, the most widespread pairs first; the
    other behaviours fill the rest of the limit, the most widespread first. The rows are ordered by the
    tier of their activity, then by servers, then customers."""
    points = dict(SIGNALS)
    best, spread = {}, defaultdict(dict)
    for _, c in commands:
        if c["detection"]:
            continue
        steps = {f for f in c["families"] if C.TIER.get(f) in tiers}
        if not steps or any((C.TIER.get(f) or 9) < min(tiers) for f in c["families"]):
            continue
        hs = list(c["servers"].values())
        unblocked = [h for h in hs if h["blocked"] == "no"]
        neither = [h for h in unblocked if h["case_created"] == "no"]
        text = c["shown"]
        signals = {}
        if unblocked:
            signals["No block"] = len(unblocked) / len(hs)
        if neither:
            signals["No case either"] = len(neither) / len(hs)
        if PASSWORD.search(text):
            signals["Password in clear text"] = 1
        if INTERNAL.search(text):
            signals["Reaches other machines"] = 1
        if len(steps) >= 2:
            signals["Several steps in one line"] = 1
        if OBFUSCATED.search(text):
            signals["Obfuscated"] = 1
        if len(hs) == 1:
            signals["This line on one server only"] = 1
        elif len(hs) >= 10:
            signals["This line on 10+ servers"] = 1
        worst = min(steps, key=lambda f: (C.TIER[f], harm_rank(f)))
        score = sum(points[s] * share for s, share in signals.items())
        target, sentence = object_of(text)
        row = {"c": c, "family": worst, "tool": tool_of(text), "target": target, "sentence": sentence,
               "score": score}
        key = (worst, row["tool"], target)
        spread[key].update(c["servers"])
        if key not in best or (score, len(hs)) > (best[key]["score"], len(best[key]["c"]["servers"])):
            best[key] = row
    for key, row in best.items():
        row["servers"] = list(spread[key].values())
    reach = lambda r: (-len(r["servers"]), -len({h["customer_id"] for h in r["servers"]}), harm_rank(r["family"]),
                       -r["score"], r["c"]["shown"])
    ranked = sorted(best.values(), key=reach)
    picked, pairs = [], set()
    for r in ranked:                        # one row for every activity-and-tool pair, while there is room
        if len(picked) >= limit:
            break
        if (r["family"], r["tool"]) not in pairs:
            pairs.add((r["family"], r["tool"]))
            picked.append(r)
    for r in ranked:                        # then the most widespread of the other behaviours
        if len(picked) >= limit:
            break
        if not any(r is q for q in picked):
            picked.append(r)
    return sorted(picked[:limit], key=lambda r: (C.TIER[r["family"]],) + reach(r))


# Sorts each interesting-lines table and numbers the rows again. The switch sorts by impact (as written: Tier 1 first,
# then most servers) or prevalence (most servers first); a click on a heading sorts by that column: behaviour A to Z,
# tier then activity, MITRE tactic by ID, servers or customers. The activity table sorts the same way by its headings.
# Each row carries its place in every order as a data- value.
SORT_JS = """{
document.querySelectorAll('table.sortable-table').forEach(tbl=>{
  const body=tbl.tBodies[0], prev=tbl.parentElement.previousElementSibling,
        buttons=prev&&prev.classList.contains('sorter')?prev.querySelectorAll('button'):[],
        heads=tbl.querySelectorAll('th[data-sort]');
  const sort=k=>{
    [...body.rows].sort((x,y)=>x.dataset[k]-y.dataset[k]).forEach((r,i)=>{
      if(r.cells[0].classList.contains('rank')) r.cells[0].textContent=i+1;
      body.appendChild(r);
    });
    buttons.forEach(b=>b.setAttribute('aria-pressed',b.dataset.sort===k));
    heads.forEach(h=>h.classList.toggle('on',h.dataset.sort===k));
  };
  buttons.forEach(b=>b.addEventListener('click',()=>sort(b.dataset.sort)));
  heads.forEach(h=>h.addEventListener('click',()=>sort(h.dataset.sort)));
});
}"""

# The tooltip of the activity chart in What attackers did: on hover or keyboard focus a row shows its servers, its
# activity and part of an attack, and its share, customers and tier. The text is set with textContent, never as HTML.
CHART_JS = """{
document.querySelectorAll('figure.act-chart').forEach(fig=>{
  const tip=fig.querySelector('.ac-tip');
  const show=(row,x,y)=>{
    const [value,name,more]=row.dataset.tip.split('|');
    tip.replaceChildren();
    [['b',value],['span',name],['small',more]].forEach(([tag,text])=>{
      const el=document.createElement(tag); el.textContent=text; tip.appendChild(el);
    });
    tip.hidden=false;
    const box=fig.getBoundingClientRect(), w=tip.offsetWidth;
    tip.style.left=Math.min(Math.max(x-box.left+14,0),box.width-w)+'px';
    tip.style.top=(y-box.top+16)+'px';
  };
  fig.querySelectorAll('a.ac-row').forEach(row=>{
    row.addEventListener('pointermove',ev=>show(row,ev.clientX,ev.clientY));
    row.addEventListener('pointerleave',()=>{tip.hidden=true;});
    row.addEventListener('focus',()=>{const r=row.querySelector('i').getBoundingClientRect();show(row,r.right,r.top);});
    row.addEventListener('blur',()=>{tip.hidden=true;});
  });
});
}"""


def tier_chip(tier):
    """The attack stage as a coloured label: rose for Tier 1, amber for Tier 2, slate for Tier 3."""
    return f"<span class='chip t{tier}'>Tier {tier}</span>"


def count_cell(n, top, tier):
    """A server count with a thin bar under it in its tier's colour, its length against the largest count in the
    table."""
    return f"<div class='cb'>{n:,}<div class='track'><i class='t{tier}' style='width:{max(2, round(100 * n / top))}%'></i></div></div>"


def stage_id(title):
    """The anchor of a part of an attack's table in What attackers did, such as stage-getting-in."""
    return "stage-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


def activity_chart(groups, units, total):
    """A bar for every row of What attackers did, under its part of an attack, in the order of an attack and, within
    a part, most servers first. Bar length is the share of all servers in the report, its colour the activity's tier.
    A part's heading gives how many servers showed any of its activities. A click on a row jumps to its table."""
    e = html.escape
    parts = []
    for title, _, stage in groups:
        rows = sorted((u for u in units if u["f"] in stage), key=lambda u: -len(u["hosts"]))
        if rows:
            reached = {(h["customer_id"], h["endpoint_id"]) for u in rows for h in u["hosts"]}
            parts.append((title, len(reached), rows))
    # The scale has four even steps of 10, 20 or 25%, the smallest that reaches past the widest bar, so the bars use
    # the width and each gridline (at every quarter of the scale) falls on a round share.
    top_share = max((100 * len(u["hosts"]) / total for _, _, rows in parts for u in rows), default=0)
    step = next(st for st in (10, 20, 25) if 4 * st >= top_share)
    domain = 4 * step
    pct = lambda share: f"{share:.0f}%" if share >= 1 else "under 1%"
    body = ["<div class='ac-row ac-axis' aria-hidden='true'><span></span><span class='ac-track'>"
            + "".join(f"<em style='left:{25 * i}%'>{step * i}%</em>" for i in range(5)) + "</span></div>"]
    for title, reached, rows in parts:
        body.append(f"<div class='ac-row ac-head'><span class='ac-name'><b>{e(title)}</b>"
                    f"<small>{reached:,} servers</small></span><span class='ac-track'></span></div>")
        for u in rows:
            n, tier = len(u["hosts"]), C.TIER[u["f"]]
            share = 100 * n / total
            cust = len({h["customer_id"] for h in u["hosts"]})
            tip = f"{n:,} servers|{u['name']} · {title}|{pct(share)} of all servers · {cust:,} customers · Tier {tier}"
            body.append(f"<a class='ac-row' href='#{stage_id(title)}' data-tip='{e(tip)}' "
                        f"aria-label='{e(u['name'])}, {e(title)}: {n:,} servers, {pct(share)} of all servers, Tier {tier}'>"
                        f"<span class='ac-name'>{e(u['name'])}</span><span class='ac-track'>"
                        f"<i class='t{tier}' style='width:{max(0.25, 100 * share / domain):.2f}%'></i><b>{n:,}</b></span></a>")
    legend = "".join(f"<span><i class='t{t}'></i>Tier {t} · {e(name.lower())}</span>" for t, name in C.TIER_NAMES.items())
    return ("<figure class='act-chart'><figcaption><b>How many servers showed each activity</b>"
            f"<span>Bar length is the share of all {total:,} servers in this report; colour is the activity's tier. A "
            "server counts in every row it fits. Click a row to go to its table.</span></figcaption>"
            f"<div class='ac-legend'>{legend}</div><div class='ac-body'>{''.join(body)}</div>"
            "<div class='ac-tip' role='tooltip' hidden></div></figure>")


# Short words that stay lower case inside a row name, as in the MITRE ATT&CK names ("Disable or Modify Tools").
SMALL_WORDS = {"a", "an", "the", "and", "or", "nor", "but", "of", "in", "on", "at", "to", "by", "for", "from", "with",
               "via", "as", "into", "per"}


def title_case(text):
    """A row name in title case, like the MITRE ATT&CK names: "saved logins for code and file servers" becomes
    "Saved Logins for Code and File Servers". Each part of a hyphenated word counts as a word, letters that are
    already capitals (IIS, API) stay capitals, and a file name such as oracle.exe is left as it is."""
    def word(w, first):
        if "." in w.strip(".,"):
            return w
        parts = w.split("-")
        # A short word stays lower case unless it starts the name or a hyphenated word ("In-Memory").
        return "-".join(p if (p in SMALL_WORDS and (i > 0 or (len(parts) == 1 and not first))) else p[:1].upper() + p[1:]
                        for i, p in enumerate(parts))
    return " ".join(word(w, i == 0) for i, w in enumerate(text.split(" ")))


def activity_name(family):
    """A family's name as a row name: payload_run becomes Payload Run."""
    return title_case(C.activity_phrase(family))


def readable(text):
    """The command line in lower case, with the script of any encoded PowerShell in it decoded and added, and so is any
    piece of a base64 script written out with echo, so a pattern also sees what the script does."""
    parts = [text]
    for m in ENCODED.finditer(text):
        blob = m.group(3)
        try:
            parts.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", "ignore"))
        except ValueError:
            pass
    parts += [piece for m in ECHOED.finditer(text) if (piece := decode_piece(m.group(1)))]
    return "\n".join(parts).lower()


def decode_piece(blob):
    """A piece cut out of a longer base64 text, decoded. The cut can fall inside a group of four characters, so each of
    the four ways to start is tried; the one that gives readable text wins. None when none does."""
    for skip in range(4):
        b = blob[skip:].rstrip("=")
        b = b[:len(b) - len(b) % 4]
        try:
            piece = base64.b64decode(b, validate=True).decode("utf-8")
        except ValueError:
            continue
        if piece and sum(ch.isprintable() or ch in "\r\n\t" for ch in piece) >= 0.95 * len(piece):
            return piece
    return None


def method_word(matched):
    """The words a MITRE pattern matched, as ai_judge.py shows them: without .exe or quotes, with single spaces, and
    net1 read as net."""
    words = re.sub(r"\s+", " ", re.sub(r"\.exe|\"", "", matched)).strip()
    return re.sub(r"^net1\b", "net", words)


def evidence(hosts, cmds, pairs):
    """The servers and the command lines that show one row of STOLEN or CAPABILITIES. A pair with no pattern takes
    every server with one of its families; a pair with a pattern takes the lines of those families that match it."""
    servers, lines = set(), []
    for fams, rx in pairs:
        if rx is None:
            servers |= {k for k, h in hosts.items() if fams & set(h["all_families"].split(";"))}
            lines += [c for c in cmds if fams & set(c["families"])]
            continue
        for c in cmds:
            if (fams is None or fams & set(c["families"])) and re.search(rx, c["readable"]):
                servers |= set(c["servers"])
                lines.append(c)
    return servers, lines


def summary_sections(hosts, cmds):
    """The two short summaries: what was stolen and what the attacker can do next, each as its own list of HTML
    pieces. A server counts in every row it has evidence for."""
    e = html.escape
    for c in cmds:
        c.setdefault("readable", readable(c["shown"]))
    customers = lambda ks: len({k[0] for k in ks})
    counts = lambda ks: f"<td class='num big'>{len(ks):,}</td><td class='num'>{customers(ks):,}</td>"
    heads = "<th class='num'>Servers</th><th class='num'>Customers</th>"

    rows, taken = [], set()
    for name, gives, pairs in STOLEN:
        ks, lines = evidence(hosts, cmds, pairs)
        if not ks:
            continue
        taken |= ks
        rx = "|".join(f"(?:{p})" for _, p in pairs if p)
        shown = [c for c in lines if rx and re.search(rx, c["shown"].lower())] or lines
        examples = pick_examples(shown, n=2)
        rows.append((-len(ks), -customers(ks), f"<tr><td class='act'><b>{e(title_case(name))}</b></td><td class='imp'>{e(gives)}</td>"
                    f"<td class='exs'>{examples}</td>{counts(ks)}</tr>"))
    # The most servers first.
    rows = [r for *_, r in sorted(rows, key=lambda r: r[:2])]
    stolen = ["<section id='stolen'><h2>What is being stolen?</h2>",
           f"<p class='note'>Attackers went after secrets on {len(taken):,} servers at {customers(taken):,} customers. "
           "Encoded PowerShell scripts are read once decoded. A server counts in every row it fits.</p>",
           f"<div class='scroll'><table class='sum'><thead><tr><th>What</th><th class='imp'>What it gives the attacker</th>"
           f"<th>Examples</th>{heads}</tr></thead><tbody>", *rows, "</tbody></table></div></section>"]

    out = ["<section id='capabilities'><h2>What can attackers do next?</h2>",
            "<p class='note'>What the access shown in the command lines lets an attacker do, the most servers first, "
            "with the evidence for it. A server counts in every row it has evidence for.</p>",
            f"<div class='scroll'><table class='sum'><thead><tr><th>Capability</th><th class='imp'>What it lets them do</th>"
            f"<th>Evidence</th>{heads}</tr></thead><tbody>"]
    caps = []
    for name, does, shows, pairs in CAPABILITIES:
        ks, _ = evidence(hosts, cmds, pairs)
        if ks:
            caps.append((-len(ks), -customers(ks), f"<tr><td class='act'><b>{e(title_case(name))}</b></td><td class='imp'>{e(does)}</td>"
                         f"<td>{e(shows)}</td>{counts(ks)}</tr>"))
    out += [r for *_, r in sorted(caps, key=lambda r: r[:2])]
    out.append("</tbody></table></div></section>")
    capabilities = out
    return stolen, capabilities



def load_hunting_leads(dataset):
    """Read hunting_leads.csv written by analyze.py; return list of dicts, empty when missing."""
    p = dataset / "hunting_leads.csv"
    if not p.exists():
        return []
    return list(G.read_csv(p))


def _risk_badge(row):
    """HTML risk badge for a hunting lead row based on ML score, signing and company."""
    ml = float(row.get("avg_ml_score") or 0)
    signed = row.get("is_process_file_signed", "1") == "1"
    has_company = bool(row.get("company_name", "").strip())
    if ml >= 20 or (not signed and not has_company):
        return "<span class='badge hi'>High</span>"
    if ml >= 10 or not signed:
        return "<span class='badge med'>Medium</span>"
    return "<span class='badge lo'>Low</span>"


def hunting_leads_section(leads, e):
    """HTML for the Hunting Leads section — rare processes oracle.exe spawned globally."""
    if not leads:
        return []
    out = ["<section id='hunting'><h2>Hunting Leads</h2>",
           "<p class='note'>Processes spawned by oracle.exe seen at 5 or fewer customers globally "
           "(threshold: rare_process_customers). Sorted by average Sophos ML score. "
           "Unsigned binaries with no known vendor and high ML scores are highest priority for manual review. "
           "Every row is a process name seen across all Sophos customers in this window — not just your intrusion set.</p>",
           "<div class='scroll'><table class='hlt'><thead><tr>"
           "<th>Risk</th><th>Process</th><th>Company</th><th class='num'>Signed</th>"
           "<th class='num' title='Average Sophos ML score'>ML</th>"
           "<th class='num' title='Average PUA score'>PUA</th>"
           "<th class='num' title='Minimum global reputation'>Rep</th>"
           "<th class='num'>Events</th><th class='num'>Customers</th><th class='num'>Hosts</th>"
           "<th>Sample command line</th></tr></thead><tbody>"]
    for row in leads:
        ml = float(row.get("avg_ml_score") or 0)
        pua = float(row.get("avg_pua_score") or 0)
        rep = row.get("min_global_rep", "")
        signed = row.get("is_process_file_signed", "1") == "1"
        signed_cell = "<span class='ok'>&#10003;</span>" if signed else "<span class='none'>&#10007;</span>"
        ml_cls = " class='hi-num'" if ml >= 20 else (" class='med-num'" if ml >= 10 else "")
        sample = e(row.get("sample_cmdline", "")[:200])
        badge = _risk_badge(row)
        out.append(f"<tr><td>{badge}</td><td class='mono'>{e(row.get('process_name',''))}</td>"
                   f"<td class='soft'>{e(row.get('company_name',''))}</td>"
                   f"<td class='num'>{signed_cell}</td>"
                   f"<td class='num'{ml_cls}>{ml:.1f}</td>"
                   f"<td class='num'>{pua:.1f}</td>"
                   f"<td class='num'>{e(str(rep))}</td>"
                   f"<td class='num'>{e(row.get('event_count',''))}</td>"
                   f"<td class='num'>{e(row.get('customer_count',''))}</td>"
                   f"<td class='num'>{e(row.get('host_count',''))}</td>"
                   f"<td class='mono small'>{sample}</td></tr>")
    out.append("</tbody></table></div></section>")
    return out


def write_html(hosts, commands, tactics, techniques, manifest, path, dataset=None):
    """A one-page summary for management. Every command line is in the CSV."""
    start, end = manifest["window_start_utc"], manifest["window_end_utc"]
    servers = list(hosts.values())
    customers = lambda hs: len({h["customer_id"] for h in hs})
    cmds = [c for _, c in commands]
    e = html.escape

    # Every server with an activity, command line or not. A rule hit is our detection, not an attacker activity.
    families = defaultdict(list)
    for h in servers:
        for f in h["all_families"].split(";"):
            if C.TIER.get(f) and f != "rule_hit":
                families[f].append(h)
    ordered = sorted(families, key=lambda f: (C.TIER[f], -len(families[f]), harm_rank(f)))

    out = []
    stolen, capabilities = summary_sections(hosts, cmds)

    # What the attackers did, one row per activity: a table for the probing no attack stage names, then one per stage
    # (ATTACK_STAGES); each opens with the most servers first. A row's MITRE tactics are the ones its activity's
    # command lines show. Tier, MITRE tactic, Servers and Customers sort a table on a click.
    # An activity found per server, not per line (a recon burst), shows the tactics of its own MITRE rules.
    fam_tactics = {f: sorted({tactics[tac] for c in cmds if f in c["families"]
                              for _, tac in techniques_of(f, c["shown"].lower())}
                             or {tactics[tac] for _, _, tac in MITRE.get(f, [])}) for f in ordered}
    # One row per activity, or per kind of it for SPLIT_BY_KIND. A kind's servers are those that ran one of its lines,
    # its tactics those its technique has in the activity's MITRE rules, and its name the technique's own name alone
    # (the part after the colon), with no activity name in front.
    units = []
    for f in ordered:
        group = [c for c in cmds if f in c["families"]]
        if f == "recon_burst":
            # The lines that made up a burst, each counted only on the servers where it was part of one.
            group = [{**c, "servers": {k: c["servers"][k] for k in c["burst"]}} for c in cmds if c["burst"]]
        if f in SPLIT_BY_KIND and group:
            kinds = defaultdict(list)
            for c in group:
                kinds[main_technique(f, c["shown"].lower())].append(c)
            for tech, lines in kinds.items():
                hs = list({k: h for c in lines for k, h in c["servers"].items()}.values())
                name = techniques.get(tech, tech or "other").split(": ", 1)[-1]
                units.append({"f": f, "name": name, "hosts": hs, "group": lines,
                              "note": KIND_NOTES.get((f, tech), C.FAMILY_NOTES[f]),
                              "impact": KIND_IMPACT.get((f, tech), FAMILY_IMPACT.get(f, "")),
                              "tactics": sorted({tactics[tac] for _, t, tac in MITRE_RES.get(f, []) if t == tech})})
        elif f in SPLIT_BY_TOOL and group:
            rows = SPLIT_BY_TOOL[f]
            tools = defaultdict(list)
            for c in group:
                text = readable(c["shown"])
                matches = lambda row: any(re.search(rx, text, re.I) for _, rx in row[1])
                tools[next((i for i, row in enumerate(rows) if matches(row)), len(rows) - 1)].append(c)
            for i, lines in sorted(tools.items()):
                hs = list({k: h for c in lines for k, h in c["servers"].items()}.values())
                name, row_tools, note, impact, tac = rows[i]
                seen = [t for t, rx in row_tools if t and any(re.search(rx, readable(c["shown"]), re.I) for c in lines)]
                if seen:
                    name += f" ({', '.join(seen)})"
                units.append({"f": f, "name": name, "hosts": hs, "group": lines,
                              "note": note or C.FAMILY_NOTES[f],
                              "impact": impact or FAMILY_IMPACT.get(f, ""),
                              "tactics": [tactics[tac]] if tac else fam_tactics[f]})
        else:
            units.append({"f": f, "name": activity_name(f), "hosts": families[f], "group": group, "tactics": fam_tactics[f],
                          "note": C.FAMILY_NOTES[f], "impact": FAMILY_IMPACT.get(f, "")})
    fam_keys = {"tier": lambda u: (C.TIER[u["f"]], -len(u["hosts"])),
                "mitre": lambda u: (u["tactics"] or [("TA9999", "")], -len(u["hosts"])),
                "spread": lambda u: (-len(u["hosts"]), C.TIER[u["f"]]),
                "cust": lambda u: (-customers(u["hosts"]), -len(u["hosts"]))}
    fam_rank = {k: {id(u): i for i, u in enumerate(sorted(units, key=key))} for k, key in fam_keys.items()}
    out += ["<section id='activities'><h2>What attackers did</h2>"]
    # Every activity no attack stage names (the Tier 3 probing and recon) comes first, then the stages in order.
    staged = {f for _, _, stage in ATTACK_STAGES for f in stage}
    groups = [PROBING + ([f for f in ordered if f not in staged],)] + ATTACK_STAGES
    out.append(activity_chart(groups, units, len(hosts)))
    for title, about, stage in groups:
        rows = sorted((u for u in units if u["f"] in stage), key=lambda u: fam_rank["spread"][id(u)])
        if not rows:
            continue
        top = max(len(u["hosts"]) for u in rows)
        out += [f"<h3 id='{stage_id(title)}'>{e(title)} <span class='cnt'>{len(rows)} row{'' if len(rows) == 1 else 's'}</span></h3><p class='note'>{e(about)}</p>",
                "<div class='scroll'><table class='acts sortable-table'><thead><tr><th>Activity</th>"
                "<th class='sortable' data-sort='tier' title='Sort by tier'>Tier</th>"
                "<th class='sortable' data-sort='mitre' title='Sort by MITRE tactic'>MITRE tactic</th><th class='imp'>Impact</th>"
                "<th>Example command lines</th><th class='num sortable on' data-sort='spread' title='Sort by servers'>Servers</th>"
                "<th class='num sortable' data-sort='cust' title='Sort by customers'>Customers</th></tr></thead><tbody>"]
        for u in rows:
            f, hs = u["f"], u["hosts"]
            examples = pick_examples(u["group"])
            ranks = "".join(f" data-{k}='{fam_rank[k][id(u)]}'" for k in fam_keys)
            mitre = "".join(f"<span class='ta'><small>{e(ref)}</small> {e(name)}</span>" for ref, name in u["tactics"]) or "–"
            out.append(f"<tr{ranks}><td class='act'><b>{e(u['name'])}</b>"
                       f"<span class='desc'>{e(u['note'])}</span></td>"
                       f"<td class='tac'>{tier_chip(C.TIER[f])}<span class='desc'>{e(C.TIER_NAMES[C.TIER[f]])}</span></td>"
                       f"<td class='mitre'>{mitre}</td><td class='imp'>{e(u['impact'])}</td>"
                       f"<td class='exs'>{examples}</td><td class='num'>{count_cell(len(hs), top, C.TIER[f])}</td>"
                       f"<td class='num'>{customers(hs):,}</td></tr>")
        out.append("</tbody></table></div>")
    out.append("</section>")
    out += stolen + capabilities
    # The most interesting command lines, in a table per part of an attack (ATTACK_STAGES).
    # Each table opens sorted by servers (Prevalence); its Impact button sorts it Tier 1 first, then by servers.
    picked = interesting(commands)
    probing = interesting(commands, tiers=(3,), limit=INTERESTING_PROBING)
    out += ["<section id='interesting'><h2>Most interesting command lines</h2>",
            f"<p class='note'>{len(picked)} different Tier 1 and Tier 2 attacker behaviours, in a table per part of an attack: "
            "getting in, maintaining access, escalating privileges, evading defenses, moving laterally and using the "
            "access, after the "
            f"{len(probing)} most widespread probing and recon behaviours (Tier 3), each with a different tool. A behaviour is an activity done with one tool on one kind of target, such as a DLL "
            "fetched with certutil or web.config read for secrets; each is shown by its most telling command line: one that "
            "got past our protection, holds a password in clear text, reaches other machines, does several steps at once or "
            "is obfuscated. Servers and customers count every server that showed the behaviour, in any of its lines. Each "
            "table starts with the behaviour seen on the most servers; Impact puts Tier 1 first, the most widespread "
            "first, then Tier 2. A long line is cut short; click it to see all of it.</p>"]
    for title, about, rows in [PROBING + (probing,)] + [(t, a, [r for r in picked if r["family"] in st])
                                                         for t, a, st in ATTACK_STAGES]:
        if not rows:
            continue
        spread = sorted(rows, key=lambda r: (-len(r["servers"]), -customers(r["servers"]), C.TIER[r["family"]], r["c"]["shown"]))
        spread_of = {id(r): i for i, r in enumerate(spread)}
        # The MITRE ATT&CK tactics the row's line shows for its activity, by tactic ID.
        for r in rows:
            r["tactics"] = sorted({tactics[tac] for _, tac in techniques_of(r["family"], r["c"]["shown"].lower())})
        label = lambda r: r["tool"] + (" · " + r["target"] if r["target"] else "")
        keys = {"cust": lambda r: (-customers(r["servers"]), -len(r["servers"])),
                "behaviour": lambda r: (label(r).lower(), -len(r["servers"])),
                "tier": lambda r: (C.TIER[r["family"]], activity_name(r["family"]), -len(r["servers"])),
                "mitre": lambda r: (r["tactics"] or [("TA9999", "")], -len(r["servers"]))}
        rank = {k: {id(r): i for i, r in enumerate(sorted(rows, key=f))} for k, f in keys.items()}
        top_spread = max(len(r["servers"]) for r in rows)
        out += [f"<h3>{e(title)} <span class='cnt'>{len(rows)} behaviour{'' if len(rows) == 1 else 's'}</span></h3><p class='note'>{e(about)}</p>",
                "<div class='sorter'><span>Sort by</span><div class='seg' role='group' aria-label='Sort the table'>"
                "<button type='button' data-sort='spread' aria-pressed='true'>Prevalence</button>"
                "<button type='button' data-sort='order' aria-pressed='false'>Impact</button></div></div>"
                "<div class='scroll'><table class='intr sortable-table'><thead><tr><th class='num'>#</th>"
                "<th class='sortable' data-sort='behaviour' title='Sort by behaviour'>Behaviour</th>"
                "<th class='sortable' data-sort='tier' title='Sort by tier'>Tier</th>"
                "<th class='sortable' data-sort='mitre' title='Sort by MITRE tactic'>MITRE tactic</th>"
                "<th class='imp'>Impact</th><th>Command line</th>"
                "<th class='num sortable on' data-sort='spread' title='Sort by prevalence'>Servers</th>"
                "<th class='num sortable' data-sort='cust' title='Sort by customers'>Customers</th>"
                "</tr></thead><tbody>"]
        # Shown by prevalence; data-order keeps the impact order for the Impact button.
        order_of = {id(r): n for n, r in enumerate(rows, 1)}
        for n, r in enumerate(spread, 1):
            c = r["c"]
            line = f"<code class='cmd'>{e(shorten(c['shown']))}</code>"
            hs = r["servers"]
            cust = customers(hs)
            ranks = "".join(f" data-{k}='{rank[k][id(r)]}'" for k in keys)
            mitre = "".join(f"<span class='ta'><small>{e(ref)}</small> {e(name)}</span>" for ref, name in r["tactics"]) or "–"
            # Per-server detail: hostname, blocked/case/MDR, first seen
            srv_rows = []
            for k, h in sorted(c["servers"].items(), key=lambda kh: kh[1]["hostname"].lower()):
                on = c["on"][k]
                first = min(on["times"])[:16] if on["times"] else ""
                last = max(on["times"])[:16] if on["times"] else ""
                bl_cls = "bl-yes" if h["blocked"] == "yes" else "bl-no"
                bl_txt = "Blocked" if h["blocked"] == "yes" else "Not blocked"
                case_cls = "case-yes" if h["case_created"] == "yes" else ""
                case_txt = "Case created" if h["case_created"] == "yes" else "No case"
                mdr_cls = "mdr-yes" if h.get("mdr") == "yes" else ""
                mdr_txt = "MDR" if h.get("mdr") == "yes" else ""
                times_txt = f"{first}" + (f" – {last}" if last != first else "")
                mdr_cell = f"<td class='{mdr_cls}'>{mdr_txt}</td>" if mdr_txt else "<td></td>"
                srv_rows.append(f"<tr><td>{e(h['hostname'])}</td><td class='{bl_cls}'>{bl_txt}</td>"
                                f"<td class='{case_cls}'>{case_txt}</td>{mdr_cell}"
                                f"<td>{e(times_txt)}</td></tr>")
            srv_detail = ""
            if srv_rows:
                summary_txt = f"{len(c['servers'])} server{'s' if len(c['servers']) != 1 else ''}"
                srv_detail = (f"<details class='srv-detail'><summary>{summary_txt}</summary>"
                              f"<table class='srv-tbl'>{''.join(srv_rows)}</table></details>")
            out.append(f"<tr data-spread='{spread_of[id(r)]}' data-order='{order_of[id(r)]}'{ranks}>"
                       f"<td class='num rank'>{n}</td><td class='act'><b>{e(label(r))}</b></td>"
                       f"<td class='tac'>{tier_chip(C.TIER[r['family']])}<span class='desc'>{e(activity_name(r['family']))}</span></td>"
                       f"<td class='mitre'>{mitre}</td>"
                       f"<td class='imp'>{e(behaviour_impact(r['family'], r['tool'], r['sentence']))}</td>"
                       f"<td class='cmdcell'>{line}<span class='desc'>{e(c['kit_note'] or c['note'])}</span>{srv_detail}</td>"
                       f"<td class='num'>{count_cell(len(hs), top_spread, C.TIER[r['family']])}</td><td class='num'>{cust:,}</td></tr>")
        out.append("</tbody></table></div>")
    out.append("</section>")
    out.append(f"<details class='sources'><summary>Data sources</summary><p>Sophos data lake: commands started by "
               f"oracle.exe processes (CVE-2026-127507 post-compromise), and our detections on those servers, {e(start)} to {e(end)} UTC.</p></details>")

    # The look of report.html: Inter, a white page, a sticky section bar and ruled tables, with colour for the
    # stages (rose, amber, slate) and the protection outcomes (green, blue, red). Each colour has its name beside it.
    css = """
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#0b1513);--ink:light-dark(#10201c,#e7efe9);--soft:light-dark(#4f625d,#9fb3ad);
  --rule:light-dark(#dbe4e1,#22332f);--tint:light-dark(#f3f7f5,#111d1a);--green:light-dark(#00463c,#7fd1b9);
  --ok:light-dark(#12a150,#3ccf7a);--case:light-dark(#3b7ddd,#6aa3f0);--none:light-dark(#e5484d,#ff6b6f);
  --t1:light-dark(#b4233c,#ff8fa3);--t1bg:light-dark(#fde8ec,#3a1820);--t2:light-dark(#975a00,#f5c26b);--t2bg:light-dark(#fff1d6,#33260f);
  --t3:light-dark(#3d5a80,#a9c1e0);--t3bg:light-dark(#e8eef6,#1a2533)}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 Inter,"Segoe UI",system-ui,sans-serif;overflow-x:clip}
.band{padding-left:max(calc(100vw / 12),16px);padding-right:max(calc(100vw / 12),16px)}
.wrap{max-width:none}
.top{padding-top:clamp(28px,4vw,48px);padding-bottom:18px}
h1{font:700 clamp(28px,3.2vw,40px)/1.1 "Inter Tight",Inter,"Segoe UI",sans-serif;letter-spacing:-.02em;margin:0;max-width:30ch}
.sub{margin:10px 0 0;color:var(--soft)}
.bar{position:sticky;top:0;z-index:2;background:var(--bg);border-bottom:1px solid var(--rule)}
.bar nav{display:flex;gap:4px 22px;overflow-x:auto;white-space:nowrap;padding:12px 0;scrollbar-width:none}
.bar a{color:var(--ink);text-decoration:none;font-size:14px}
.bar a:hover{color:var(--green);text-decoration:underline}
main{padding-top:24px;padding-bottom:64px}
section{scroll-margin-top:60px}
h2{font:700 26px/1.15 "Inter Tight",Inter,"Segoe UI",sans-serif;letter-spacing:-.01em;margin:48px 0 10px}
p.note{max-width:90ch;color:var(--soft);margin:0 0 14px}
.scroll{overflow-x:auto;margin:4px 0 20px}
table{border-collapse:collapse;width:100%;font-size:14px}
th{text-align:left;font-weight:600;padding:8px 14px 8px 0;border-bottom:1.5px solid var(--ink);vertical-align:bottom}
td{padding:12px 14px 12px 0;border-bottom:1px solid var(--rule);vertical-align:top}
th.num,td.num{width:1%;text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;padding-left:14px}
tbody tr:hover td{background:var(--tint)}
td.big{font:700 18px/1.3 "Inter Tight",Inter,sans-serif}
.imp{width:22%;color:var(--soft)}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap;margin-bottom:6px}
.chip.t1{color:var(--t1);background:var(--t1bg)}.chip.t2{color:var(--t2);background:var(--t2bg)}.chip.t3{color:var(--t3);background:var(--t3bg)}
td.act b{display:block;font-weight:600}
table.acts td.act{width:20%}table.acts td.tac{width:11%}table.acts td.mitre{width:12%}table.acts .imp{width:17%}
td.tac .desc{display:block;color:var(--ink);font-size:13.5px}
td.act .desc{display:block;margin-top:4px;color:var(--soft);font-size:13px}
code.ex{display:block;margin-top:6px;padding:5px 9px;border-radius:6px;background:var(--tint);
  font:12.5px/1.45 Consolas,"Cascadia Mono",monospace;font-variant-ligatures:none;overflow-wrap:anywhere}
.exs code.ex:first-child{margin-top:0}
.cb{font:700 16px/1.3 "Inter Tight",Inter,sans-serif;width:90px;margin-left:auto}
.track{height:5px;margin-top:6px;background:var(--tint);border-radius:0 3px 3px 0;text-align:left}
.track i{display:block;height:5px;border-radius:0 3px 3px 0}.track .t1{background:var(--t1)}.track .t2{background:var(--t2)}.track .t3{background:var(--t3)}
table.intr td.cmdcell{width:33%}table.intr td.act{width:13%}table.intr .imp{width:17%}table.intr td.tac{width:11%}table.intr td.mitre{width:10%}
table.intr td.tac .desc{display:block;color:var(--ink);font-size:13.5px}
.ta{display:block;font-size:13.5px}.ta small{display:block;font:12px Consolas,monospace;color:var(--soft)}
th.sortable.on{color:var(--green)}
th.sortable{cursor:pointer;white-space:nowrap}th.sortable::after{content:' \\2195';color:var(--soft);font-weight:400}th.sortable:hover{color:var(--green)}
#interesting h3,#activities h3{display:flex;align-items:center;gap:10px;margin:34px 0 8px;font:700 20px/1.2 "Inter Tight",Inter,"Segoe UI",sans-serif}
#interesting h3 .chip,#activities h3 .chip{margin:0}
#interesting h3 .cnt,#activities h3 .cnt{font:500 14px Inter,sans-serif;color:var(--soft)}
table.intr td.rank{color:var(--soft);font-weight:600;padding-left:0;padding-right:14px;text-align:left}
code.cmd{display:block;padding:6px 9px;border-radius:6px;background:var(--tint);
  font:12.5px/1.45 Consolas,"Cascadia Mono",monospace;font-variant-ligatures:none;overflow-wrap:anywhere}
td.cmdcell .desc,td.act .desc{display:block;margin-top:5px;color:var(--soft);font-size:13px}
.sorter{display:flex;align-items:center;gap:10px;margin:4px 0 14px}
.sorter>span{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--soft)}
.seg{display:inline-flex;gap:2px;padding:3px;border:1px solid var(--rule);border-radius:999px;background:var(--tint)}
.seg button{appearance:none;border:0;margin:0;background:transparent;color:var(--soft);cursor:pointer;
  font:600 13px/1 Inter,"Segoe UI",system-ui,sans-serif;padding:8px 16px;border-radius:999px;transition:background .15s,color .15s}
.seg button:hover{color:var(--ink)}
.seg button[aria-pressed='true']{background:var(--green);color:var(--bg);box-shadow:0 1px 2px rgba(0,0,0,.15)}
.seg button:focus-visible{outline:2px solid var(--case);outline-offset:2px}
table.sum td.act{width:18%}table.sum .imp{width:28%}table.sum td.exs{width:30%}
.act-chart{position:relative;margin:10px 0 30px;max-width:1180px}
.act-chart figcaption b{display:block;font:700 18px/1.3 "Inter Tight",Inter,sans-serif;letter-spacing:-.01em}
.act-chart figcaption span{display:block;color:var(--soft);font-size:13.5px;margin:3px 0 0}
.ac-legend{display:flex;flex-wrap:wrap;gap:6px 20px;margin:14px 0 4px;font-size:13px;color:var(--soft)}
.ac-legend span{display:inline-flex;align-items:center;gap:7px}
.ac-legend i{width:12px;height:12px;border-radius:3px}
.act-chart .t1{background:var(--t1)}.act-chart .t2{background:var(--t2)}.act-chart .t3{background:var(--t3)}
.ac-row{display:grid;grid-template-columns:270px 1fr;align-items:stretch;color:var(--ink);text-decoration:none}
.ac-name{display:flex;align-items:center;gap:8px;padding:0 16px 0 14px;font-size:13.5px;line-height:1.25;border-radius:4px 0 0 4px}
.ac-track{position:relative;display:flex;align-items:center;gap:8px;min-height:27px;border-left:1px solid var(--soft);
  background:linear-gradient(to right,transparent calc(25% - 1px),var(--rule) calc(25% - 1px),var(--rule) 25%,transparent 25%,
    transparent calc(50% - 1px),var(--rule) calc(50% - 1px),var(--rule) 50%,transparent 50%,
    transparent calc(75% - 1px),var(--rule) calc(75% - 1px),var(--rule) 75%,transparent 75%,
    transparent calc(100% - 1px),var(--rule) calc(100% - 1px))}
.ac-track i{display:block;flex:none;height:15px;border-radius:0 4px 4px 0;transition:filter .12s}
.ac-track b{font-size:13px;font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap}
a.ac-row:hover .ac-name,a.ac-row:focus-visible .ac-name{background:var(--tint)}
a.ac-row:hover .ac-track i,a.ac-row:focus-visible .ac-track i{filter:brightness(1.15)}
a.ac-row:focus-visible{outline:2px solid var(--case);outline-offset:-2px}
.ac-head .ac-name{padding:16px 16px 5px 0;font:600 12px/1.2 Inter,sans-serif;letter-spacing:.06em;text-transform:uppercase}
.ac-head .ac-name small{font:500 12px Inter,sans-serif;letter-spacing:0;text-transform:none;color:var(--soft)}
.ac-axis .ac-track{min-height:22px;border-left-color:transparent;background:none}
.ac-axis em{position:absolute;bottom:4px;transform:translateX(-50%);font:500 11.5px Inter,sans-serif;font-style:normal;
  color:var(--soft);font-variant-numeric:tabular-nums}
.ac-axis em:first-child{transform:translateX(-1px)}
.ac-tip{position:absolute;z-index:3;pointer-events:none;background:var(--bg);color:var(--ink);border:1px solid var(--rule);
  border-radius:8px;padding:8px 12px;box-shadow:0 6px 18px rgba(0,0,0,.14);font-size:13px;white-space:nowrap}
.ac-tip b{display:block;font-size:15px}.ac-tip span{display:block}.ac-tip small{display:block;color:var(--soft)}
@media(max-width:760px){.ac-row{grid-template-columns:150px 1fr}.ac-name{font-size:12.5px;padding-left:4px}}
details.sources{font-size:14px;color:var(--soft);margin:20px 0 0}
details.sources summary{cursor:pointer;width:max-content}
details.srv-detail{margin-top:8px}
details.srv-detail summary{font-size:12.5px;color:var(--soft);cursor:pointer;list-style:none;user-select:none}
details.srv-detail summary::before{content:'▶ ';font-size:10px}
details.srv-detail[open] summary::before{content:'▼ '}
table.srv-tbl{width:100%;margin-top:6px;font-size:12.5px;border:none}
table.srv-tbl td{padding:4px 10px 4px 0;border:none;vertical-align:middle;color:var(--soft)}
table.srv-tbl td:first-child{font-weight:600;color:var(--ink);min-width:120px}
.bl-yes{color:var(--ok)}.bl-no{color:var(--none)}.case-yes{color:var(--case)}.mdr-yes{color:var(--green)}
table.hlt{font-size:13.5px}
table.hlt td{padding:10px 12px 10px 0;vertical-align:top}
table.hlt th{padding:8px 12px 8px 0}
.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px}
.small{font-size:12px}
.soft{color:var(--soft)}
.ok{color:var(--ok)}.none{color:var(--none)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap}
.badge.hi{color:var(--t1);background:var(--t1bg)}.badge.med{color:var(--t2);background:var(--t2bg)}.badge.lo{color:var(--t3);background:var(--t3bg)}
.hi-num{color:var(--t1);font-weight:700}.med-num{color:var(--t2);font-weight:600}
.kpis{display:grid;grid-template-columns:repeat(2,minmax(0,260px));gap:14px;margin:28px 0 8px}
.kpi{border:1px solid var(--rule);border-top:4px solid var(--ink);border-radius:8px;padding:16px 18px}
.kpi b{display:block;font:700 36px/1.1 "Inter Tight",Inter,sans-serif;letter-spacing:-.02em}
.kpi span{display:block;margin-top:6px;color:var(--soft);font-size:14px}
@media print{.bar{display:none}tr{break-inside:avoid}.scroll{overflow:visible}}
"""
    # The headline numbers at the top of the page: how many servers were attacked and how many command lines they ran.
    tiles = ("<div class='kpis'>"
             f"<div class='kpi'><b>{len(servers):,}</b><span>servers attacked<br>at {customers(servers):,} customers</span></div>"
             f"<div class='kpi'><b>{len(cmds):,}</b><span>distinct command lines<br>run on those servers</span></div>"
             "</div>")
    # Hunting leads section — rare oracle.exe child processes from rarity aggregation query
    leads = load_hunting_leads(dataset) if dataset else []
    out += hunting_leads_section(leads, e)

    nav_items = [("activities", "What attackers did"), ("stolen", "What is stolen"),
                 ("capabilities", "What attackers can do next"), ("interesting", "Most interesting command lines")]
    if leads:
        nav_items.append(("hunting", "Hunting Leads"))
    nav = "".join(f"<a href='#{i}'>{n}</a>" for i, n in nav_items)
    doc = ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
           "<meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>Oracle Post-Compromise Analysis · CVE-2026-127507</title>"
           "<link rel='preconnect' href='https://fonts.googleapis.com'><link rel='preconnect' href='https://fonts.gstatic.com' crossorigin>"
           "<link href='https://fonts.googleapis.com/css2?family=Inter+Tight:wght@600;700&family=Inter:wght@400;500;600;700&display=swap' rel='stylesheet'>"
           f"<style>{css}</style></head><body>"
           "<header class='top band'><div class='wrap'>"
           "<h1>Oracle Post-Compromise Analysis · CVE-2026-127507</h1>"
           f"<p class='sub'>oracle.exe child process activity · {e(start)} to {e(end)} UTC</p></div></header>"
           f"<div class='bar band'><nav>{nav}</nav></div><main class='band'><div class='wrap'>{tiles}{''.join(out)}</div></main>"
           f"<script>{SORT_JS}{CHART_JS}</script></body></html>")
    path.write_text(doc, encoding="utf-8")


def main():
    args = sys.argv[1:]
    judgments = None
    if len(args) == 3 and args[1] == "--judgments":
        judgments = Path(args[2]).resolve()
    elif len(args) != 1:
        sys.exit(__doc__)
    run = Path(args[0]).resolve()
    dataset, out = run / "dataset", run / "reports"
    if not (dataset / "hosts.csv").exists():
        sys.exit(f"No dataset in {dataset}: run analyze.py for this window first.")
    out.mkdir(exist_ok=True)
    # The run's own judgments, written by ai_judge.py.
    judgments = judgments or run / "judgments.json"
    if not judgments.exists():
        sys.exit(f"No {judgments}: run ai_judge.py for this window first.")
    print(f"Judgments: {judgments}")
    load_judgments(judgments)
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    techniques, tactics = mitre_names()
    print("Reading the dataset ...")
    hosts, commands = collect(dataset, run)
    pre = A.report_prefix(run)
    write_csv(commands, techniques, tactics, out / f"{pre}all_command_lines.csv")
    write_html(hosts, commands, tactics, techniques, manifest, out / f"{pre}command_lines_summary.html", dataset=dataset)
    print(f"{len(commands):,} distinct command lines on {len(hosts):,} servers; wrote {pre}all_command_lines.csv and "
          f"{pre}command_lines_summary.html to {out}")


if __name__ == "__main__":
    main()
