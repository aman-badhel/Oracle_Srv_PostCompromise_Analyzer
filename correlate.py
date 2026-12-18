"""
Aggressive correlation for analyze.py --correlate: win back the attacker activity that depth-1 oracle.exe child
process tracking cannot see.

The oracle_descendants query captures only direct children of oracle.exe, and it loses the chain when the attacker
hands execution to something else: a scheduled task or a service they created runs under svchost.exe or services.exe,
not directly under oracle.exe. Two links recover that activity, using only data analyze.py has already pulled for the
intrusion set (the runtime technique events, which carry sophos_pid and parent_sophos_pid):

  deep_chain       A process whose parent is a known oracle.exe child (or an earlier deep_chain process), but which the
                   oracle_descendants query did not report. Its depth continues the count: 2, 3 and so on.
  scheduled_task   A process that matches the action of a scheduled task the attacker created, and started after the
  service          task (or service) was created, under the process that normally launches it (svchost.exe, taskeng.exe,
                   taskhostw.exe, services.exe). Its descendants follow it. These processes are not under oracle.exe
                   directly, so they take depth 0, as a CryptoGuard hit does; correlated.csv says which task or service
                   linked them.

The processes found are classified like any other command line and become activities of their server, so a server
whose payload only ran from a task can reach a higher tier. Coverage is the sensor's runtime technique events (process
spawns, script executions, downloads and the like), not every process start, so a process that raised no technique
cannot be linked.
"""
import re
from collections import Counter, defaultdict

import classifier as C

# Processes that start a scheduled task's action or a service.
LAUNCHERS = {"svchost.exe", "taskeng.exe", "taskhostw.exe", "services.exe"}
# Programs a task or service can wrap its real command in: matching one of these on the name alone would link every
# cmd.exe on the server, so the action's arguments have to appear in the command line as well.
GENERIC_EXE = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
               "regsvr32.exe", "msiexec.exe", "conhost.exe", "sc.exe", "schtasks.exe"}
MIN_ARG_LEN = 8
MAX_ROUNDS = 3                 # a task can create another task: follow that many hops
MAX_MATCHES = 200              # processes linked to one task or service
SKEW = 5                       # seconds the technique event may come before the creating command's event

TASK_CREATE = re.compile(r"schtasks(?:\.exe)?\s.*?/create\b", re.I | re.S)
TASK_NAME = re.compile(r"/tn\s+(?:\\?\"(.*?)\\?\"|'(.*?)'|(\S+))", re.I)
TASK_ACTION = re.compile(r"/tr\s+(.+?)(?=\s+/[a-z]{1,3}\b|\s*$)", re.I | re.S)
SC_CREATE = re.compile(r"\bsc(?:\.exe)?\s+create\s+(?:\\?\"(.*?)\\?\"|(\S+))\s.*?binpath=\s*(.+?)(?=\s+[a-z]+=\s|\s*$)",
                       re.I | re.S)
PS_SERVICE = re.compile(r"new-service\b.*?-name\s+['\"]?([^\s'\"]+).*?-binarypathname\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+))", re.I | re.S)
PS_TASK_EXE = re.compile(r"new-scheduledtaskaction\b.*?-execute\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+))", re.I | re.S)
PS_TASK_ARG = re.compile(r"new-scheduledtaskaction\b.*?-argument\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+))", re.I | re.S)
PS_TASK_NAME = re.compile(r"register-scheduledtask\b.*?-taskname\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+))", re.I | re.S)
ENV = [(re.compile(r"%(systemroot|windir)%", re.I), r"c:\\windows"), (re.compile(r"%systemdrive%", re.I), "c:")]


def first(m, *groups):
    for g in groups or range(1, (m.re.groups or 0) + 1):
        if m.group(g):
            return m.group(g)
    return ""


def norm_cmd(text):
    """A command or task action as it is compared: lower case, no quotes or escaped quotes, one space between words."""
    text = (text or "").replace('\\"', '"').replace('"', "").replace("'", "").lower()
    for rx, rep in ENV:
        text = rx.sub(rep, text)
    return " ".join(text.split())


def split_exe(action):
    """(executable, arguments) of a normalised action."""
    m = re.match(r"^(\S+?\.(?:exe|bat|cmd|ps1|vbs|js|hta|com|scr|dll))\b\s*(.*)$", action)
    if m:
        return m.group(1), m.group(2)
    parts = action.split(" ", 1)
    return parts[0], parts[1] if len(parts) > 1 else ""


def base(path):
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def artifacts_in(cmd):
    """The scheduled tasks and services a command line creates: [(kind, name, action text)]."""
    text = C.decode_payloads(cmd)
    out = []
    if TASK_CREATE.search(text):
        n, a = TASK_NAME.search(text), TASK_ACTION.search(text)
        if a:
            out.append(("scheduled_task", first(n) if n else "", a.group(1)))
    for m in SC_CREATE.finditer(text):
        out.append(("service", m.group(1) or m.group(2), m.group(3)))
    m = PS_SERVICE.search(text)
    if m:
        out.append(("service", m.group(1), first(m, 2, 3, 4)))
    m = PS_TASK_EXE.search(text)
    if m:
        a = PS_TASK_ARG.search(text)
        n = PS_TASK_NAME.search(text)
        out.append(("scheduled_task", first(n) if n else "", (first(m) + " " + (first(a) if a else "")).strip()))
    return out


def matches(action, proc):
    """Whether a process looks like the start of a task or service action. Returns "high", "medium" or None."""
    exe, args = split_exe(norm_cmd(action))
    if not exe:
        return None
    pcmd, ppath = norm_cmd(proc["cmd"]), norm_cmd(proc["path"])
    if base(exe) != base(ppath) and base(exe) != proc["name"].lower():
        return None
    if base(exe) in GENERIC_EXE:
        if proc["parent"].lower() not in LAUNCHERS or len(args) < MIN_ARG_LEN or args not in pcmd:
            return None
        return "medium"
    if "\\" in exe and exe.startswith(("c:", "d:", "e:")) and exe != ppath:
        return None
    return "high"


def correlate(members, desc_csv, tech_csvs, read_csv, epoch, periodic):
    """Find the processes the oracle_descendants query missed. Adds them to each host's signals and returns
    (links, pids): links is one dict per process found, for correlated.csv; pids is {(customer, endpoint): sophos_pids}
    to count as linked to oracle.exe when judging detections."""
    # 1. The processes reported as oracle.exe children, with their depth.
    known = defaultdict(dict)                       # host -> {sophos_pid: depth}
    creators = defaultdict(list)                    # host -> [(time, kind, name, action, command, depth)]
    for row in read_csv(desc_csv):
        key = (row["customer_id"], row["endpoint_id"])
        if key not in members:
            continue
        pid = row.get("sophos_pid")
        if pid:
            known[key][pid] = int(row.get("depth") or 1)
        t = epoch(row.get("time")) or 0
        for kind, name, action in artifacts_in(row.get("process_command_line") or ""):
            creators[key].append((t, kind, name, action, row.get("process_command_line"), int(row.get("depth") or 1)))

    # 2. Every other process the sensor recorded on those servers, once each.
    procs = defaultdict(dict)                       # host -> {sophos_pid: process}
    children = defaultdict(lambda: defaultdict(list))
    for path in tech_csvs:
        for row in read_csv(path):
            key = (row["customer_id"], row["endpoint_id"])
            pid, ppid, cmd = row.get("sophos_pid"), row.get("parent_sophos_pid"), row.get("process_command_line") or ""
            if key not in members or not pid or pid in known[key] or not (cmd or row.get("process_path")):
                continue
            t = epoch(row.get("time")) or 0
            p = procs[key].get(pid)
            if p is None:
                p = procs[key][pid] = {"pid": pid, "ppid": ppid, "time": t, "name": (row.get("process_name") or "").lower(),
                                       "path": row.get("process_path") or "", "cmd": cmd or row.get("process_path"),
                                       "parent": row.get("parent_process_name") or ""}
                children[key][ppid].append(p)
            else:
                p["time"] = min(p["time"], t)
                if not p["cmd"] and cmd:
                    p["cmd"] = cmd

    # 3. Walk the chains: deep ones from the known tree, then from every process a task or service started.
    links = []
    linked = defaultdict(dict)                      # host -> {sophos_pid: link}

    def grow(key, root_pid, depth, link):
        """Add the descendants of root_pid; depth is None below a task or service (depth 0), else the next depth."""
        todo = [(root_pid, depth)]
        while todo:
            pid, d = todo.pop()
            for p in children[key].get(pid, []):
                if p["pid"] in linked[key]:
                    continue
                nd = None if d is None else d + 1
                linked[key][p["pid"]] = dict(link, depth=nd if nd is not None else 0, proc=p, link=link["link"])
                todo.append((p["pid"], nd))

    for key in members:
        for pid, depth in list(known[key].items()):
            grow(key, pid, depth, {"link": "deep_chain", "via": "", "created": "", "created_by": "", "confidence": "high"})

        seen_art = set()
        for _ in range(MAX_ROUNDS):
            # Commands that create a task or service: those under IIS, and those the correlated processes ran.
            sources = list(creators[key])
            for pid, l in linked[key].items():
                for kind, name, action in artifacts_in(l["proc"]["cmd"]):
                    sources.append((l["proc"]["time"], kind, name, action, l["proc"]["cmd"], l["depth"]))
            new = 0
            for t, kind, name, action, command, _d in sources:
                if (kind, name, action) in seen_art:
                    continue
                seen_art.add((kind, name, action))
                if C.benign(C.decode_payloads(command or "")):
                    continue
                hits = 0
                for p in sorted(procs[key].values(), key=lambda p: p["time"]):
                    if p["pid"] in linked[key] or p["time"] < t - SKEW:
                        continue
                    conf = matches(action, p)
                    if not conf:
                        continue
                    link = {"link": kind, "via": name or action, "created": t, "created_by": command, "confidence": conf}
                    linked[key][p["pid"]] = dict(link, depth=0, proc=p)
                    grow(key, p["pid"], None, link)
                    new += 1
                    hits += 1
                    if hits >= MAX_MATCHES:
                        break
            if not new:
                break

    # 4. Classify what was found; the application's own repeated commands are dropped, as for oracle descendants.
    per_cmd = Counter((key, C.normalise(l["proc"]["cmd"])) for key, d in linked.items() for l in d.values())
    pids = {}
    for key, found in linked.items():
        h = members[key]
        pids[key] = set(found)
        for pid, l in sorted(found.items(), key=lambda kv: kv[1]["proc"]["time"]):
            p, cmd = l["proc"], l["proc"]["cmd"]
            norm = C.normalise(cmd)
            if per_cmd[(key, norm)] > periodic:
                continue
            fams, campaigns, targets, text = C.classify(cmd)
            for fam in fams:
                h.signals.append((fam, p["time"], norm, cmd, (str(l["depth"]), p["name"], p["parent"], "")))
            for c in campaigns:
                h.campaigns[c] += 1
            links.append({"customer_id": h.customer, "endpoint_id": h.endpoint, "hostname": h.hostname, "time": p["time"],
                          "link": l["link"], "via": l["via"], "created": l["created"], "created_by": l["created_by"],
                          "confidence": l["confidence"], "depth": l["depth"], "sophos_pid": pid, "parent_sophos_pid": p["ppid"],
                          "process_name": p["name"], "parent_process_name": p["parent"], "command_line": cmd,
                          "families": ";".join(fams)})
    return links, pids
