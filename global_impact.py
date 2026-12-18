"""
The global impact analysis: one document that grows with every run of impact_assessment.py.

Each run stores what it found in a state file (global_impact_state.json, in the folder that holds the runs) under the name of its window,
then the document (global_impact_analysis.md, next to it) is written again from the state of all windows. Running a window again replaces
its entry, so nothing is counted twice. Windows may overlap (a daily window and a weekly one): servers and customers are counted once.

The document is laid out as headings, not a table:

  ## Category                   Requiring further action, Transient activities
  ### Type                      the part of an attack
  #### Subtype                  by tier, then alphabetically; each has What is it, Downstream capabilities gained, Guidance, Prevalence, Hunting Guide

What is it, Downstream capabilities gained and the Data Lake (with its SQL queries) and event journal searches are the text of the newest window that saw the subtype.
Prevalence adds up every window: the servers and customers are the union of the windows. The Hunting Guide merges the rules and techniques seen in
any window, the ones seen in the most windows first, each as it was in the newest window that saw it.
"""

import hashlib
import json
from pathlib import Path

STATE = "global_impact_state.json"
DOC = "global_impact_analysis.md"
MACHINES = "global_impact_machines.csv"      # customerId, machineId, tier, category, type, subtype: every machine seen on each subtype in any window
SHOWN = 10          # rules, IOCs and techniques listed under a subtype; the per-window report has them all in its CSV


def short(x):
    """A server or customer id, shortened so the state file stays small (48 bits: a collision among tens of thousands of ids is very unlikely)."""
    return hashlib.blake2b(str(x).encode(), digest_size=6).hexdigest()


# Subtypes that were renamed: windows recorded under the old name are shown under the new one.
RENAMED = {("Moving Laterally", "Scheduled Task"): "Remote Scheduled Task"}


def pct(n, total):
    p = n / max(total, 1) * 100
    return "<1%" if 0 < p < 0.5 else f"{p:.0f}%"


def plural(n, word):
    return f"{n:,} {word if n == 1 else word + 's'}"


def load_state(folder):
    p = Path(folder) / STATE
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"windows": {}}


def record(state, window, manifest, all_servers, rows, pairs=None):
    """Put what one run found into the state, replacing an earlier run of the same window."""
    state["windows"][window] = {
        "start": manifest.get("window_start_utc", ""), "end": manifest.get("window_end_utc", ""),
        "servers": sorted({short(s) for s in all_servers}),
        "rows": [{
            "category": r["category"], "type": r["type"], "subtype": r["subtype"], "tier": r["tier"], "what": r["what"], "gains": r["gains"], "guidance": r.get("guidance", ""),
            "pairs": sorted([c, m] for c, m in (pairs or {}).get((r["type"], r["subtype"]), ())),     # (customer id, machine id), not shortened: the machines CSV lists them
            "servers": sorted({short(s) for s in r["server_ids"]}), "customers": sorted({short(c) for c in r["customer_ids"]}),
            "first": r["first"], "last": r["last"], "prot": r["prot"], "ioc": r["ioc"], "techs": r["techs"], "lake": r["lake"], "sql": r["sql"], "journals": r["journals"],
        } for r in rows],
    }
    return state


def merged(windows, rows_of, field):
    """The items of a list seen in any window: newest window's version of each, the most windows first, the newest window's order within that."""
    seen, count = {}, {}
    for w in reversed(windows):                      # newest first
        for x in rows_of[w].get(field, []):
            name = x["name"] if isinstance(x, dict) else x.split(" (", 1)[0]
            count[name] = count.get(name, 0) + 1
            seen.setdefault(name, x)
    return [seen[n] for n in sorted(seen, key=lambda n: -count[n])], count


def tech_lines(x):
    """One technique as a list item, with what it needs to be hunted when it is generic."""
    s = [f"- `{x['name']}`{x['head'][len(x['name']):]}" + (f": {x['desc']}" if x["desc"] else "") + (f" **{x['vdl']}**" if x["vdl"] else "")]
    if x["generic"]:
        s.append(f"  - *Generic: {x['why']}.* Search `runtime_activity_iceberg`: `{x['sql']}`")
        if x["fields"]:
            s.append("  - Fields: " + "; ".join(f"`{f.split(' = ', 1)[0]}` = {f.split(' = ', 1)[1]}" if " = " in f else f"`{f}`" for f in x["fields"]))
        if x["narrow"]:
            s.append("  - Narrow with: " + "; ".join(f"`{n}`" if "=" in n else n for n in x["narrow"]))
    return s


def listing(title, items, none, show=SHOWN):
    if not items:
        return [f"**{title}:** {none}", ""]
    out = [f"**{title}:**", ""]
    for x in items[:show]:
        out += tech_lines(x) if isinstance(x, dict) else [f"- `{x}`"]
    if len(items) > show:
        out.append(f"- and {len(items) - show} more (in the CSV of the window's report)")
    return out + [""]


def sql_section(queries):
    """The SQL queries of a subtype, as a section of its own."""
    if not queries:
        return []
    out = [f"**SQL queries for the Sophos Data Lake ({len(queries)}):**", ""]
    for title, sql in queries:
        out += [f"**{title}**", "", "```sql", sql, "```", ""]
    return out


def render(state, types, categories, notes):
    """The Markdown of the document. `types` is [(type, what it is)] in attack order, `categories` the category names in order, `notes` their text."""
    windows = sorted(state["windows"], key=lambda w: (state["windows"][w]["end"] or w.split("_")[-1], w))      # oldest to newest by the end of the window
    if not windows:
        return ""
    all_servers = set().union(*(set(state["windows"][w]["servers"]) for w in windows))
    by_key = {}                                       # (category, type, subtype) -> {window: row}
    for w in windows:
        for r in state["windows"][w]["rows"]:
            by_key.setdefault((r["category"], r["type"], RENAMED.get((r["type"], r["subtype"]), r["subtype"])), {})[w] = r
    L = ["# NemesOracle global impact analysis", "",
         f"What attackers did under `oracle.exe` after the exploit (CVE-2026-127507), what it gives them, how widespread it has been and how to find it, "
         f"over every window analysed so far: {len(windows)} windows from {state['windows'][windows[0]]['start'] or windows[0]} to {state['windows'][windows[-1]]['end'] or windows[-1]}, "
         f"{len(all_servers):,} exploited servers. It is written again by every run of `impact_assessment.py`; a window run again replaces its earlier entry. "
         "Windows may overlap, so servers and customers are counted once. Each window's own report (`impact_assessment.md`) has the table and every rule.", "",
         "**Prevalence** is the servers and customers across all windows. **What is it**, **Downstream capabilities gained**, **Guidance** and the searches by hand are from the newest window that saw the subtype. "
         f"The **Hunting Guide** merges the rules and techniques seen in any window, the ones seen in the most windows first, each as in the newest window that saw it (the percentages are of that window's commands); "
         f"the first {SHOWN} of each list are shown. Subtypes are in order of tier (1 is payload or impact, 2 foothold, privilege escalation or evasion, 3 probe or recon), then alphabetically.", "",
         "Windows: " + ", ".join(f"`{w}`" for w in windows), ""]
    L += machines_intro(MACHINES, "every machine seen on each subtype in any window (tier and category as in the newest window that saw the subtype)")
    about = dict(types)
    for cat in categories:
        in_cat = {k: v for k, v in by_key.items() if k[0] == cat}
        cat_servers = set().union(*(set(r["servers"]) for v in in_cat.values() for r in v.values())) if in_cat else set()
        L += [f"## {cat}", "", notes[cat], "",
              f"{plural(len(in_cat), 'subtype')} seen, on {plural(len(cat_servers), 'server')} ({pct(len(cat_servers), len(all_servers))} of the exploited servers).", ""]
        for t, _ in types:
            subs = sorted((k for k in in_cat if k[1] == t), key=lambda k: (in_cat[k][[w for w in windows if w in in_cat[k]][-1]]["tier"], k[2].lower()))
            if not subs:
                continue
            L += [f"### {t}", "", about[t], ""]
            for k in subs:
                rows_of = in_cat[k]
                ws = [w for w in windows if w in rows_of]
                new = rows_of[ws[-1]]
                servers = set().union(*(set(rows_of[w]["servers"]) for w in ws))
                customers = set().union(*(set(rows_of[w]["customers"]) for w in ws))
                firsts = [rows_of[w]["first"] for w in ws if rows_of[w]["first"]]
                lasts = [rows_of[w]["last"] for w in ws if rows_of[w]["last"]]
                L += [f"#### {k[2]}", "", f"Tier {new['tier']}", "",
                      "**What is it**", "", new["what"], "",
                      "**Downstream capabilities gained**", "", new["gains"], "",
                      *(["**Guidance**", "", new["guidance"], ""] if new.get("guidance") else []),
                      "**Prevalence**", "",
                      f"- {plural(len(servers), 'server')} ({pct(len(servers), len(all_servers))} of the exploited servers), {plural(len(customers), 'customer')}",
                      f"- seen in {len(ws)} of {len(windows)} windows" + (f", first {min(firsts)}, last {max(lasts)} (UTC)" if firsts and lasts else ""),
                      f"- newest window ({ws[-1]}): {plural(len(rows_of[ws[-1]]['servers']), 'server')}, {plural(len(rows_of[ws[-1]]['customers']), 'customer')}", "",
                      "**Hunting Guide**", ""]
                prot, _ = merged(ws, rows_of, "prot")
                ioc, _ = merged(ws, rows_of, "ioc")
                techs, _ = merged(ws, rows_of, "techs")
                L += listing("Protection rules", prot, "none fired on it") + listing("RuntimeIOCs", ioc, "none fired on it") + listing("RuntimeTechniques", techs, "none fired on it", 8)
                L += listing("Sophos Data Lake", new["lake"], "nothing listed", 99) + sql_section(new.get("sql", [])) + listing("Windows event journals", new["journals"], "nothing listed", 99)
    return "\n".join(L).rstrip() + "\n"



def machines_intro(link, scope):
    """The paragraph at the top of a report that says what the machines CSV is and how to use it with the report. `scope` is what the file covers."""
    return ["## Affected machines (CSV)", "",
            f"[{link}]({link}) lists {scope}, one row per machine per subtype it was seen on, so it shows which customers and machines were affected by what. "
            "A machine that was seen on several subtypes has a row for each.", "",
            "| Column | What it is |", "|---|---|",
            "| `customerId` | The customer the machine belongs to. |",
            "| `machineId` | The affected server (the endpoint id). |",
            "| `tier` | 1 is payload or impact, 2 foothold, privilege escalation or evasion, 3 probe or recon. Tier 1 is the most urgent. |",
            "| `category` | *Requiring further action* (something is left to deal with after the vulnerability is patched) or *Transient activities* (over once it is patched and the Oracle database server restarted). |",
            "| `type` | The part of an attack, as in the report: Probing and Recon, Getting in, Maintaining Access, and so on. |",
            "| `subtype` | The row within that type. |", "",
            "**To act on a customer:** find their rows in the CSV, then look up each `type` and `subtype` in this report (under its `category`). "
            "The row there says what it is, what the attacker can do now, the **Guidance** for what to remove, rotate or reset, and how to hunt for it.", ""]


def machine_rows(state):
    """(customerId, machineId, tier, category, type, subtype) for every machine seen on a subtype in any window; the tier is the newest window's.
    Windows recorded before machines were kept add nothing until they are run again."""
    windows = sorted(state["windows"], key=lambda w: (state["windows"][w]["end"] or w.split("_")[-1], w))
    out = {}
    for w in windows:                                  # oldest to newest, so the newest tier wins
        for r in state["windows"][w]["rows"]:
            sub = RENAMED.get((r["type"], r["subtype"]), r["subtype"])
            for c, m in r.get("pairs", []):
                out[(c, m, r["type"], sub)] = (r["tier"], r["category"])
    return [(c, m, t, cat, ty, sub) for (c, m, ty, sub), (t, cat) in sorted(out.items(), key=lambda kv: (kv[1][0], kv[0][2], kv[0][3], kv[0][0], kv[0][1]))]


def write_machines(path, rows):
    import csv
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["customerId", "machineId", "tier", "category", "type", "subtype"])
        w.writerows(rows)


def update(folder, window, manifest, all_servers, rows, types, categories, notes, finish=lambda s: s, pairs=None):
    """Record this run, write the state, the document and the machines CSV; returns the document's path."""
    folder = Path(folder)
    state = record(load_state(folder), window, manifest, all_servers, rows, pairs)
    (folder / STATE).write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
    write_machines(folder / MACHINES, machine_rows(state))
    doc = folder / DOC
    doc.write_text(finish(render(state, types, categories, notes)), encoding="utf-8")
    return doc


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        sys.exit("Usage: py global_impact.py runs     (writes global_impact_machines.csv again from global_impact_state.json)")
    folder = Path(sys.argv[1])
    state = load_state(folder)
    rows = machine_rows(state)
    write_machines(folder / MACHINES, rows)
    missing = [w for w, v in state["windows"].items() if not any(r.get("pairs") for r in v["rows"])]
    print(f"{len(rows):,} rows from {len(state['windows']) - len(missing)} windows -> {folder / MACHINES}")
    if missing:
        print(f"{len(missing)} windows have no machine ids in the state (run before they were kept); run impact_assessment.py on them: " + ", ".join(sorted(missing)))
