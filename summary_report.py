"""
Write the short gap analysis summary of one run, or of one 24-hour period of a daily run.

Usage (Python 3.10+):
  py summary_report.py runs/2026-12-13T1300Z_2026-12-14T1300Z
  py summary_report.py runs/2026-12-09T1300Z_2026-12-14T1300Z/daily/2026-12-13T1300Z
  py summary_report.py <folder> --out DIR --judgments FILE

The summary has the numbers of the gap analysis report in the form of a two-page brief:
  Scope        how many servers were attacked and blocked, and how many Tier 1 or 2 servers are left unblocked
  Techniques   what the attacker ran on those unblocked servers
  Initial Access  "Getting in" (downloads, payloads, web shell / OS command injection): how much of it was blocked, and what ran unblocked
  Impact          "Using the access" (secrets, data, coins, ransom): the same two tables

Every number is counted from the folder's dataset the way gap_report.py counts it (so the summary and the report
agree, including the command lines ai_validate.py left out). The words that say what a behaviour does come from a
judgments.json: FILE if given, else the folder's own, else (for a period of a daily run) the run's, else
judgments_reference.json beside this script (reviewed by hand), so a gap analysis report needs no ai_judge.py run.
gap_report.py runs this script at the end of every report.

Output: "Gap Analysis Report - <day>.md" in DIR, or in the folder's reports/ folder. <day> is the day the window
ends, such as Dec 14; a window longer than 24 hours is named by its first and last day, such as Dec 9 - Dec 14.
"""
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import analyze as A
import classifier as C
import command_report as R
import gap_report as G

# The two parts of the summary: its heading, and the part of an attack (gap_report.ACCESS_GROUPS) it covers.
SECTIONS = [("Initial Access", "Getting in"), ("Impact", "Using the access")]
BEHAVIOURS_SHOWN = 6          # behaviours listed for each activity
TECHNIQUES_SHOWN = 8          # activities listed under Techniques
EXAMPLE_CHARS = 300


def day(d):
    return f"{A.MONTHS[d.month - 1]} {d.day}"


def label(manifest):
    """The day the window starts, or the first and last day of a window longer than 24 hours."""
    start = datetime.fromisoformat(manifest["window_start_utc"])
    end = datetime.fromisoformat(manifest["window_end_utc"])
    return day(start) if end - start <= timedelta(hours=24) else f"{day(start)} - {day(end)}"


def plural(n, word):
    return f"{n:,} {word}{'s' * (n != 1)}"


def code(text):
    """Text as a code span that cannot end early or run on: it has no backtick, no line break or other run of white
    space, and no backslash last (a backslash before the closing backtick escapes it in some renderers, Confluence's
    among them, and the span then swallows the rest of the page)."""
    text = re.sub(r"\s+", " ", text.replace("`", "'")).strip()
    return "`" + text + (" " if text.endswith("\\") else "") + "`"


def example(text, in_table=True):
    """A command line as a code span, its base64 blobs and its length cut as command_lines_summary.html cuts them. In a
    table cell a pipe would end the cell, so it is escaped there only."""
    span = code(R.shorten(text))
    return span.replace("|", "\\|") if in_table else span


FORMATTED = re.compile(r"[^\s,;()]*[_*<>\[\]\\][^\s,;()]*")


def prose(text):
    """Text for a table cell or a bullet. A word that markdown would read as formatting (a file name with an underscore,
    an angle bracket, a backslash) goes into a code span instead of being escaped, because pasted into Confluence an
    escape can show as a stray backslash. A pipe, which would end a table cell, becomes a slash."""
    def wrap(m):
        word, tail = m.group(0), ""
        while word and word[-1] in ".:!?":
            word, tail = word[:-1], word[-1] + tail
        return code(word) + tail
    return FORMATTED.sub(wrap, text.replace("|", "/"))


def what_it_does(family, line):
    """What a behaviour did and what the attacker can do next, from the judgments file."""
    return R.behaviour_impact(family, R.tool_of(line))


def scope(all_hosts, lsp_count, ranked):
    """The Scope bullets."""
    blocked = sum(h["blocked"] == "yes" for h in all_hosts) - lsp_count
    unblocked = [h for h in ranked if h["tier"] in ("1", "2")]
    out = [f"- {plural(len(all_hosts), 'Oracle database server')} at {plural(len({h['customer_id'] for h in all_hosts}), 'customer')} showed "
           f"attack activity or a web-server rule hit. {blocked:,} of them had a blocking hit in the data lake."]
    if lsp_count:
        out.append(f"- {plural(lsp_count, 'more server')} that LSP shows as blocked {'was' if lsp_count == 1 else 'were'} also left out.")
    if not unblocked:
        return out + ["- **No unblocked Tier 1 or 2 server**."]
    tiers = ", ".join(f"{sum(h['tier'] == t for h in unblocked):,} Tier {t} ({C.TIER_NAMES[int(t)].lower()})"
                      for t in ("1", "2") if any(h["tier"] == t for h in unblocked))
    cases = sum(h["case_created"] == "yes" for h in unblocked)
    out.append(f"- **{plural(len(unblocked), 'unblocked Tier 1 or 2 server')}**: {tiers}. "
               + (f"A detection raised a case for {cases:,} of them and {len(unblocked) - cases:,} {'has' if len(unblocked) - cases == 1 else 'have'} no case."
                  if cases else "None has a case."))
    return out


def techniques(run, ranked):
    """The Techniques bullets: what ran unblocked on the unblocked Tier 1 and 2 servers, activity by activity."""
    wanted = {h["endpoint_id"] for h in ranked if h["tier"] in ("1", "2")}
    by_family = defaultdict(lambda: {"servers": set(), "line": "", "runs": 0})
    for tier, servers in G.unblocked_activity(run).items():
        for ep, families in servers.items():
            if ep not in wanted:
                continue
            for family, d in families.items():
                f = by_family[family]
                f["servers"].add(ep)
                if (d["line_runs"], len(d["line"])) > (f["runs"], len(f["line"])):
                    f["line"], f["runs"] = d["line"], d["line_runs"]
    out = []
    for family, f in sorted(by_family.items(), key=lambda kv: (-len(kv[1]["servers"]), kv[0]))[:TECHNIQUES_SHOWN]:
        out.append(f"- **{G.family_title(family)}** ({plural(len(f['servers']), 'server')}): {prose(what_it_does(family, f['line']))}  \n"
                   f"  {example(f['line'], in_table=False)}")
    return out or ["- None."]


def family_rows(split, hosts, invalid, families):
    """The activities of one part of an attack with their counts: [(family, runs blocked, kept not-blocked lines)],
    most servers with an unblocked run first. A not-blocked line that ai_validate.py judged not to show its family is
    left out, as in the report."""
    rows = []
    for family, yes, no in split:
        if family not in families:
            continue
        kept = [(l, r) for l, r in no if (family, l["key"]) not in invalid]
        if sum(len(r) for _, r in yes + kept):
            rows.append((family, yes, kept))
    unblocked_servers = lambda kept: {ep for _, runs in kept for ep, _ in runs}
    rows.sort(key=lambda r: (-len(unblocked_servers(r[2])), -sum(len(x) for _, x in r[2]), r[0]))
    return rows


def performance(rows, hosts, first_column):
    """The Block/Detect Performance table."""
    out = [f"| {first_column} | Servers with a not-blocked run | Customers | Runs not blocked | Runs in total | Blocked share |",
           "| --- | --- | --- | --- | --- | --- |"]
    all_servers, all_blocked, all_unblocked = set(), 0, 0
    for family, yes, kept in rows:
        servers = {ep for _, runs in kept for ep, _ in runs}
        blocked, unblocked = sum(len(r) for _, r in yes), sum(len(r) for _, r in kept)
        all_servers |= servers
        all_blocked += blocked
        all_unblocked += unblocked
        out.append(f"| {G.family_title(family)} | {len(servers):,} | {len({hosts[ep]['customer_id'] for ep in servers}):,} | "
                   f"{unblocked:,} | {blocked + unblocked:,} | {round(100 * blocked / (blocked + unblocked))}% |")
    total = all_blocked + all_unblocked
    out.append(f"| **All** | **{len(all_servers):,}** | **{len({hosts[ep]['customer_id'] for ep in all_servers}):,}** | "
               f"**{all_unblocked:,}** | **{total:,}** | **{round(100 * all_blocked / total) if total else 0}%** |")
    return out


def breakdown(rows, hosts, first_column):
    """The Breakdown table: for each activity, its most widespread behaviours among the not-blocked runs. A behaviour is
    a tool or method (command_report.tool_of); the example is its command line on the most servers."""
    out = [f"| {first_column} | Behaviour | Servers | What it does | Example command line |", "| --- | --- | --- | --- | --- |"]
    for family, yes, kept in rows:
        name = G.family_title(family)
        if not kept:
            runs = sum(len(r) for _, r in yes)
            servers = len({ep for _, r in yes for ep, _ in r})
            out.append(f"| {name} | none went unblocked | 0 | All {plural(runs, 'run')} ({plural(servers, 'server')}) "
                       f"{'was' if runs == 1 else 'were'} blocked. | – |")
            continue
        by_tool = defaultdict(lambda: {"servers": set(), "line": None, "best": (0, 0)})
        for line, runs in kept:
            g = by_tool[R.tool_of(line["shown"])]
            eps = {ep for ep, _ in runs}
            g["servers"] |= eps
            if (len(eps), len(runs)) > g["best"]:
                g["line"], g["best"] = line, (len(eps), len(runs))
        for tool, g in sorted(by_tool.items(), key=lambda kv: (-len(kv[1]["servers"]), kv[0]))[:BEHAVIOURS_SHOWN]:
            out.append(f"| {name} | {prose(tool[:1].upper() + tool[1:])} | {len(g['servers']):,} | {prose(what_it_does(family, g['line']['shown']))} | "
                       f"{example(g['line']['shown'])} |")
    return out


def main():
    args = sys.argv[1:]
    options = {}
    for flag in ("--out", "--judgments"):
        if flag in args:
            i = args.index(flag)
            options[flag] = args[i + 1]
            del args[i:i + 2]
    if len(args) != 1:
        sys.exit(__doc__)
    run = Path(args[0]).resolve()
    if not (run / "dataset" / "manifest.json").exists():
        sys.exit(f"No dataset with a manifest.json in {run / 'dataset'}: run analyze.py (or daily_report.py) first.")
    candidates = ([Path(options["--judgments"])] if "--judgments" in options
                  else [run / "judgments.json", run.parent.parent / "judgments.json", G.HERE / "judgments_reference.json"])
    judgments = next(p for p in candidates if p.exists())
    R.load_judgments(judgments)
    manifest = json.loads((run / "dataset" / "manifest.json").read_text(encoding="utf-8"))
    all_hosts, lsp_count, ranked = G.read_hosts(run)
    split, hosts = G.access_split(run, G.ACCESS_FAMILIES)
    invalid = G.access_verdicts(run)
    when = label(manifest)
    lines = [f"# Gap Analysis Report - {when}", "", "## Report", "", "**Scope**", "", *scope(all_hosts, lsp_count, ranked), "",
             "**Techniques used on the unblocked Tier 1 and 2 servers**", "", *techniques(run, ranked), ""]
    for heading, title in SECTIONS:
        families = next(f for t, _, f in G.ACCESS_GROUPS if t == title)
        rows = family_rows(split, hosts, invalid, families)
        lines += [f"## {heading} Performance", "", *performance(rows, hosts, "Activity"), "",
                  f"## {heading} Breakdown", "", *breakdown(rows, hosts, "Activity"), ""]
    lines += [f"For all the other behaviours, see the HTML report, `{A.report_prefix(run)}report.html`.", ""]
    out = Path(options["--out"]) if "--out" in options else run / "reports"
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"Gap Analysis Report - {when}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {path}")


if __name__ == "__main__":
    main()
