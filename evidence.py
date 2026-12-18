"""
Write the evidence digest that ai_judge.py gives the model: a short summary of one run's attacker command lines.

Usage:
  py evidence.py runs/2026-12-10T1500Z_2026-12-11T1500Z

The digest holds, for each activity family, the most widespread different command lines (near-duplicates left out,
as in the example columns of the summary page), with the servers and customers that ran each; the activity-and-tool
pairs of the most interesting lines; the targets a line can work on; and the MITRE ATT&CK names in
mitre_names.json. The same dataset always gives the same digest.

Output: runs/<window>/evidence.json
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

import classifier as C
import command_report as R

LINES_PER_FAMILY = 25       # the most widespread different lines of each family
LINE_CHARS = 400            # a longer line is cut, and so is the decoded text of an encoded one
LINES_PER_BEHAVIOUR = 3


def cut(text, n=LINE_CHARS):
    return text if len(text) <= n else text[:n] + " …"


def line_entry(c, servers=None):
    """One command line for the digest: how widespread it is, the line, and the script hidden in it, if any."""
    servers = servers if servers is not None else c["servers"]
    entry = {"servers": len(servers), "customers": len({k[0] for k in servers}), "text": cut(c["shown"])}
    decoded = R.readable(c["shown"])[len(c["shown"]):].strip()
    if decoded:
        entry["decoded"] = cut(decoded)
    return entry


def widest(group, n):
    """The n most widespread lines of a group, one for each different start (look), most servers first."""
    seen, out = set(), []
    for c in sorted(group, key=lambda c: (-len(c["servers"]), c["shown"])):
        if R.look(c["shown"]) in seen:
            continue
        seen.add(R.look(c["shown"]))
        out.append(c)
        if len(out) == n:
            break
    return out


def digest(run):
    hosts, commands = R.collect(run / "dataset", run)
    cmds = [c for _, c in commands]
    by_family = defaultdict(list)
    for h in hosts.values():
        for f in h["all_families"].split(";"):
            if f and f not in ("rule_hit", "dr_persist_22a"):
                by_family[f].append(h)
    families = []
    for f in sorted(by_family, key=lambda f: (C.TIER.get(f) or 9, -len(by_family[f]), f)):
        if f == "recon_burst":
            # A burst has no line of its own: its lines are the ones run in the burst, on the servers of the burst.
            group = [{**c, "servers": {k: c["servers"][k] for k in c["burst"]}} for c in cmds if c["burst"]]
        else:
            group = [c for c in cmds if f in c["families"]]
        families.append({
            "family": f, "tier": C.TIER.get(f), "covers": C.FAMILY_NOTES.get(f, ""),
            "servers": len(by_family[f]), "customers": len({h["customer_id"] for h in by_family[f]}),
            "distinct_lines": len(group),
            "lines": [line_entry(c) for c in widest(group, LINES_PER_FAMILY)],
        })

    behaviours = defaultdict(lambda: {"targets": set(), "servers": {}, "lines": []})
    for r in R.interesting(commands):
        b = behaviours[(r["family"], r["tool"])]
        b["targets"].add(r["target"] or "none")
        b["servers"].update({(h["customer_id"], h["endpoint_id"]): h for h in r["servers"]})
        if len(b["lines"]) < LINES_PER_BEHAVIOUR:
            b["lines"].append(cut(r["c"]["shown"], 300))
    behaviour_list = [{"family": f, "tool": t, "targets": sorted(b["targets"]), "servers": len(b["servers"]),
                       "lines": b["lines"]} for (f, t), b in sorted(behaviours.items())]

    objects = []
    for name, rx in R.OBJECT_PATTERNS:
        group = [c for c in cmds if R.object_of(c["shown"])[0] == name]
        objects.append({"target": name, "pattern": rx.pattern, "servers": len(R.servers_of(group)),
                        "example": cut(widest(group, 1)[0]["shown"], 300) if group else None})

    techniques, tactics = R.mitre_names()
    return {
        "window": json.loads((run / "dataset" / "manifest.json").read_text(encoding="utf-8")).get("window_start_utc", ""),
        "servers": len(hosts), "customers": len({h["customer_id"] for h in hosts.values()}),
        "families": families,
        "behaviours": behaviour_list,
        "targets": objects,
        "tools": sorted(R.TOOL_NAMES),
        "tactics": [{"key": k, "id": ref, "name": name} for k, (ref, name) in sorted(tactics.items(), key=lambda kv: kv[1][0])],
        "techniques": [{"id": t, "name": n} for t, n in sorted(techniques.items())],
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    run = Path(sys.argv[1]).resolve()
    if not (run / "dataset" / "hosts.csv").exists():
        sys.exit(f"No dataset in {run / 'dataset'}: run analyze.py for this window first.")
    d = digest(run)
    out = run / "evidence.json"
    out.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {out}: {len(d['families'])} families, {sum(len(f['lines']) for f in d['families'])} lines, "
          f"{len(d['behaviours'])} activity-and-tool pairs, {out.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
