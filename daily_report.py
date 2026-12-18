"""
Count the intrusion set for each full 24-hour period of a run, from the rows analyze.py already pulled, and chart it.

Each period is classified on its own data, exactly as analyze.py does it, so a server's blocks and cases count only
inside that period. The periods are counted back from the end of the window, so the latest one is a full day. A shorter
period at the start of the window is left out. A server counts in every period it was attacked in.

Usage:
  py daily_report.py runs/2026-12-09T1300Z_2026-12-13T1300Z
  py daily_report.py runs/2026-12-09T1300Z_2026-12-13T1300Z --fresh

Classifying a period takes minutes, so a period whose dataset is already in its folder is reused; --fresh classifies
every period again. No Athena access is needed.

The data lake does not carry every block that LSP shows, so each period has its own LSP check. For every period the
script writes an LSP search over the Tier 1 and 2 servers that show no block in the data lake: lsp_check.txt as a
text query (set the period's time range in LSP yourself) and lsp_check_dsl.json as QueryDSL with the period's time
range inside it. Paste the machine IDs that LSP shows as blocked in that period into lsp_blocked.txt in the same
period folder, one per line (the counts LSP prints beside the IDs are ignored), and run the script again: those servers
then count as blocked in that period only. An empty lsp_blocked.txt records that LSP showed no blocks for the period.
The QueryDSL assumes the LSP time field is named in LSP_TIME_FIELD below.

Output, in runs/<window>/:
  daily/<period>/dataset/         the period's dataset, in the layout analyze.py writes
  daily/<period>/lsp_check.txt, lsp_check_dsl.json   the period's LSP search
  daily/<period>/lsp_blocked.txt  yours: the machine IDs LSP shows as blocked in the period
  reports/                        (every file name starts with the day the window ends, such as Dec14_)
  reports/daily_counts.csv        one row per period: the intrusion set, its Tier 1 and 2 servers, and how many of them
                                  saw no block, no block and a case, and no block and no case
  reports/daily_summary.html      the counts as charts and a table, in the look of the command-line summary
"""
import csv
import html
import json
import re
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import analyze as A
import command_report as CR
import gap_report as G

csv.field_size_limit(2**31 - 1)
HERE = Path(__file__).resolve().parent
e = html.escape

LSP_TIME_FIELD = "@timestamp"

# Pixels of the plot area of the column charts, the bars-and-line chart and the small activity charts.
SHORT, LINE, PANEL = 280, 240, 130
# A column segment prints its count inside only when it is at least this many pixels tall.
LABEL_MIN = 16
PERCENT_STEPS = (0.5, 1, 2, 2.5, 5, 10, 20, 25, 50, 100)
COUNT_STEPS = (1, 2, 5, 10, 20, 25, 30, 40, 50, 60, 75, 100, 150, 200, 250, 300, 400, 500, 1000)

pct = lambda n, of: 100 * n / of if of else 0


# --------------------------------------------------------------------------------------------------
# Counting
# --------------------------------------------------------------------------------------------------
def full_days(start, end):
    """The (start, end) of each full 24-hour period in the window, oldest first, counted back from the end."""
    days = []
    hi = end
    while hi - timedelta(days=1) >= start:
        days.append((hi - timedelta(days=1), hi))
        hi -= timedelta(days=1)
    return days[::-1]


def cut(src, dst, column, lo, hi):
    """Copy the rows of src whose time (in the named column, as epoch seconds or a timestamp) falls in [lo, hi) to dst."""
    with open(src, encoding="utf-8", errors="replace", newline="") as fi, open(dst, "w", encoding="utf-8", newline="") as fo:
        r = csv.DictReader(fi)
        w = csv.DictWriter(fo, fieldnames=r.fieldnames)
        w.writeheader()
        for row in r:
            t = A.epoch(row[column])
            if t is not None and lo <= t < hi:
                w.writerow(row)


def build_period(run, folder, lo, hi):
    """Classify the rows of one period as analyze.py does and write its dataset to folder/dataset. The period's rows
    are cut out of the run's raw pulls into a temporary folder, which is thrown away afterwards."""
    raw = run / "raw"
    a, b = int(lo.timestamp()), int(hi.timestamp())
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cut(raw / "oracle_descendants.csv", tmp / "oracle_descendants.csv", "time", a, b)
        hits = []
        for p in sorted(raw.glob("intrusion_set_hits_*.csv")):
            cut(p, tmp / p.name, "ioc_time", a, b)
            hits.append(tmp / p.name)
        members, _ = A.build_set(tmp / "oracle_descendants.csv")
        A.write_dataset(members, tmp / "oracle_descendants.csv", hits, sorted(raw.glob("customer_licences_*.csv")),
                        folder / "dataset")


def write_period_manifest(folder, lo, hi):
    """The period's manifest.json, next to its dataset, with the period as its window. It lets gap_report.py build a gap
    analysis report of the period: py gap_report.py <folder>."""
    manifest = {"window_start_utc": f"{lo:%Y-%m-%d %H:%M}", "window_end_utc": f"{hi:%Y-%m-%d %H:%M}"}
    (folder / "dataset" / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")


def write_lsp_queries(folder, hosts, lo, hi):
    """The LSP search for the period: the Tier 1 and 2 servers with no block in the data lake. LSP stores machine IDs
    without dashes."""
    ids = [h["endpoint_id"].replace("-", "") for h in hosts if h["tier"] in ("1", "2") and h["blocked"] == "no"]
    quoted = " or ".join(f'"{i}"' for i in ids)
    # Silent detections are the ones whose threat name ends in "!s".
    (folder / "lsp_check.txt").write_text(f"customer.machine_id: ({quoted}) and not threat.name.keyword: *!s\n", encoding="utf-8")
    stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    dsl = {"query": {"bool": {
        "filter": [{"terms": {"customer.machine_id": ids}},
                   {"range": {LSP_TIME_FIELD: {"gte": stamp(lo), "lt": stamp(hi)}}}],
        "must_not": [{"wildcard": {"threat.name.keyword": "*!s"}}]}}}
    (folder / "lsp_check_dsl.json").write_text(json.dumps(dsl, indent=2) + "\n", encoding="utf-8")


def count_period(folder, lo, hi):
    """One period's counts, from its dataset. Servers listed in the period's lsp_blocked.txt count as blocked."""
    hosts = list(A.read_csv(folder / "dataset" / "hosts.csv"))
    write_lsp_queries(folder, hosts, lo, hi)
    lsp = G.read_lsp_blocked(folder)
    moved = 0
    for h in hosts:
        if h["blocked"] == "no" and h["endpoint_id"].replace("-", "") in lsp:
            h["blocked"] = "yes"
            moved += h["tier"] in ("1", "2")
    t12 = [h for h in hosts if h["tier"] in ("1", "2")]
    tiers = Counter(h["tier"] for h in hosts)
    return {
        "from": when(lo), "to": when(hi), "days": f"{lo:%a} to {hi:%a}",
        "set": len(hosts), "tiers": [tiers[str(t)] for t in (1, 2, 3)],
        # The activities each server showed, counted once per server.
        "families": Counter(f for h in hosts for f in set(h["all_families"].split(";"))),
        "t12": len(t12),
        "nb": sum(h["blocked"] == "no" for h in t12),
        "cs": sum(h["blocked"] == "no" and h["case_created"] == "yes" for h in t12),
        "nc": sum(h["blocked"] == "no" and h["case_created"] == "no" for h in t12),
        "lsp_list": (folder / "lsp_blocked.txt").exists(), "lsp_moved": moved}


def when(t):
    return f"{t.day} {t:%b} {t:%H:%M}"


# --------------------------------------------------------------------------------------------------
# The page
# --------------------------------------------------------------------------------------------------
def page_css():
    """The styles of the command-line summary, which the charts reuse for their figure, legend, axis and tooltip, and
    the styles of the charts that summary does not have."""
    source = (HERE / "command_report.py").read_text(encoding="utf-8")
    css = re.search(r'css = """(.*?)"""', source, re.S).group(1)
    return css + """
.lc-area{position:relative;height:var(--h)}
.lc-area svg{position:absolute;inset:0;width:100%;height:100%;overflow:visible}
.lc-area polyline{fill:none;stroke:var(--ink);stroke-width:2;stroke-linejoin:round;vector-effect:non-scaling-stroke}
.lc-pt{position:absolute;width:0;height:0}
.lc-pt i{position:absolute;left:-5px;top:-5px;width:10px;height:10px;border-radius:50%;background:var(--ink);box-shadow:0 0 0 2px var(--bg)}
.lc-pt b{position:absolute;bottom:11px;left:0;transform:translateX(-50%);white-space:nowrap;font:700 16px/1.2 "Inter Tight",Inter,sans-serif;
  background:var(--bg);padding:0 6px;border-radius:4px}
.lc-slot{position:absolute;top:0;bottom:0;display:flex;justify-content:center;align-items:flex-end}
.lc-bar{position:relative;width:62%;max-width:110px;background:var(--rule);border-radius:5px 5px 0 0}
.lc-bar b{position:absolute;left:0;right:0;text-align:center;font:600 12.5px Inter,sans-serif;font-variant-numeric:tabular-nums}
.lc-bar b.in{bottom:3px}.lc-bar b.out{bottom:calc(100% + 3px)}
.vc-grid em.r{right:auto;left:calc(100% + 10px)}
.ac-legend .ln{background:var(--ink)}.ac-legend .nb{background:var(--rule)}
.lc-hit{position:absolute;top:0;bottom:0;border-radius:6px}
.lc-hit:hover,.lc-hit:focus-visible{background:color-mix(in srgb,var(--ink) 6%,transparent);outline:none}
.panels{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 32px}
.panels .act-chart{margin:10px 0 14px}
.panels .vc-plot{margin:30px 8px 0 44px}
@media(max-width:900px){.panels{grid-template-columns:1fr}}
.lc-labs{display:grid;grid-template-columns:repeat(var(--n),1fr)}
.vc-plot{position:relative;margin:34px 52px 0 52px;padding-bottom:4px}
.vc-grid{position:absolute;left:0;right:0;top:0;height:var(--h);pointer-events:none}
.vc-grid div{position:absolute;left:0;right:0;border-top:1px solid var(--rule)}
.vc-grid div:first-child{border-top-color:var(--soft)}
.vc-grid em{position:absolute;right:calc(100% + 10px);top:-8px;font:500 11.5px Inter,sans-serif;font-style:normal;
  color:var(--soft);font-variant-numeric:tabular-nums}
.vc-cols{position:relative;display:grid;grid-template-columns:repeat(var(--n),1fr);gap:0 10px}
a.vc-col{display:flex;flex-direction:column;color:var(--ink);text-decoration:none;border-radius:6px}
.vc-bar{height:var(--h);display:flex;justify-content:center;align-items:flex-end}
.vc-stack{position:relative;width:min(62%,110px);display:flex;flex-direction:column-reverse;border-radius:5px 5px 0 0;
  transition:filter .12s}
.vc-stack i{display:flex;align-items:center;justify-content:center;font:600 12.5px Inter,sans-serif;font-style:normal;
  font-variant-numeric:tabular-nums;color:light-dark(#fff,#0b1513)}
.vc-stack i:last-of-type{border-radius:5px 5px 0 0}
.vc-val{position:absolute;bottom:calc(100% + 5px);left:50%;transform:translateX(-50%);text-align:center;white-space:nowrap;line-height:1.2;background:var(--bg);padding:0 6px;border-radius:4px}
.vc-val b{display:block;font:700 18px/1.15 "Inter Tight",Inter,sans-serif}
a.vc-col:hover .vc-stack,a.vc-col:focus-visible .vc-stack{filter:brightness(1.15)}
a.vc-col:focus-visible{outline:2px solid var(--case);outline-offset:2px}
a.vc-col:hover .vc-lab{background:var(--tint)}
.vc-lab{margin-top:8px;padding:6px 4px;text-align:center;font-size:13px;line-height:1.3;border-radius:4px}
.vc-lab b{display:block;font-weight:600}.vc-lab small{display:block;color:var(--soft);font-size:12px}
@media(max-width:760px){.vc-plot{margin-left:38px;margin-right:38px}.vc-lab{font-size:11.5px}.vc-val b{font-size:15px}}
"""


# The tooltip is the activity chart's styled box. Every element with data-tip shows its text on hover or keyboard
# focus: the first line in bold, each other line below it.
PAGE_SCRIPT = """
document.querySelectorAll('figure.act-chart').forEach(fig=>{
  const tip=fig.querySelector('.ac-tip');
  const show=(el,x,y)=>{
    tip.replaceChildren();
    el.dataset.tip.split('|').forEach((text,i)=>{
      const line=document.createElement(i?'span':'b'); line.textContent=text; tip.appendChild(line);
    });
    tip.hidden=false;
    const box=fig.getBoundingClientRect(), w=tip.offsetWidth;
    tip.style.left=Math.min(Math.max(x-box.left+14,0),box.width-w)+'px';
    tip.style.top=(y-box.top+16)+'px';
  };
  fig.querySelectorAll('[data-tip]').forEach(el=>{
    el.addEventListener('pointermove',ev=>show(el,ev.clientX,ev.clientY));
    el.addEventListener('pointerleave',()=>{tip.hidden=true;});
    el.addEventListener('focus',()=>{const r=el.getBoundingClientRect();show(el,r.left+r.width/2,r.top+r.height/2);});
    el.addEventListener('blur',()=>{tip.hidden=true;});
  });
});
"""


def period_label(item):
    """The text under a period's marks: its start and end, then the weekdays they fall on."""
    return f"<b>{e(item['from'])}</b><b>to {e(item['to'])}</b><small>{item['days']}</small>"


def column_chart(title, caption, legend, items, plot_height, steps, axis_text):
    """Upright columns. Each item: from, to, days (the period), value (the column's height), segments [(class, value,
    count, name)] that add up to the value, the line above the column (top), aria text and, optionally, tip (hover
    text, lines split by |). A segment prints its count when it is tall enough. Without a tip, hovering a column lists
    its total and every segment's count. The axis has four even steps, the smallest round step that reaches past the
    tallest column."""
    step = next(s for s in steps if 4 * s >= max(i["value"] for i in items))
    domain = 4 * step
    grid = "".join(f"<div style='bottom:{25 * k}%'><em>{axis_text(step * k)}</em></div>" for k in range(5))
    cols = []
    for it in items:
        segs = ""
        for cls, value, count, name in it["segments"]:
            fits = value / domain * plot_height >= LABEL_MIN
            inside = f"{count:,}" if count and fits else ""
            segs += f"<i class='{cls}' style='height:{100 * value / it['value'] if it['value'] else 0:.2f}%'>{inside}</i>"
        tip = e(it["tip"] if "tip" in it else
                "|".join([f"{it['value']:,} servers"] + [f"{name}: {count:,}" for _, _, count, name in it["segments"]]))
        cols.append(
            f"<a class='vc-col' href='#numbers' data-tip='{tip}' aria-label='{e(it['aria'])}'>"
            f"<span class='vc-bar'><span class='vc-stack' style='height:{100 * it['value'] / domain:.2f}%'>{segs}"
            f"<span class='vc-val'><b>{it['top']}</b></span></span></span>"
            f"<span class='vc-lab'>{period_label(it)}</span></a>")
    return (f"<figure class='act-chart' style='--h:{plot_height}px'><figcaption><b>{title}</b><span>{caption}</span></figcaption>"
            f"{legend}<div class='vc-plot'><div class='vc-grid'>{grid}</div>"
            f"<div class='vc-cols' style='--n:{len(items)}'>{''.join(cols)}</div></div>"
            "<div class='ac-tip' role='tooltip' hidden></div></figure>")


def bars_and_line_chart(title, legend, points, plot_height):
    """Bars and a line over the periods, on two axes with the same four gridlines: the bars read on the left axis
    (counts) and the line on the right (percentages). Each point: from, to, days, count (bar), percent (line), tip
    (hover text, lines split by |) and aria text. Each axis is four even steps, the smallest round step that reaches
    past its tallest mark; marks sit in the middle of each period's slot."""
    count_step = next(s for s in COUNT_STEPS if 4 * s >= max(p["count"] for p in points))
    percent_step = next(s for s in PERCENT_STEPS if 4 * s >= max(p["percent"] for p in points))
    count_top, percent_top = 4 * count_step, 4 * percent_step
    grid = "".join(f"<div style='bottom:{25 * k}%'><em>{count_step * k:,}</em><em class='r'>{percent_step * k:g}%</em></div>"
                   for k in range(5))
    n = len(points)
    xs = [100 * (i + 0.5) / n for i in range(n)]
    ys = [100 * p["percent"] / percent_top for p in points]
    line = " ".join(f"{x:.2f},{100 - y:.2f}" for x, y in zip(xs, ys))
    bars = ""
    for i, p in enumerate(points):
        # A count prints inside its bar when the bar is tall enough, and above it otherwise.
        inside = p["count"] / count_top * plot_height >= 22
        bars += (f"<div class='lc-slot' style='left:{100 * i / n:.2f}%;width:{100 / n:.2f}%'>"
                 f"<span class='lc-bar' style='height:{100 * p['count'] / count_top:.2f}%'>"
                 f"<b class='{'in' if inside else 'out'}'>{p['count']:,}</b></span></div>")
    dots = "".join(
        f"<span class='lc-pt' style='left:{x:.2f}%;bottom:{y:.2f}%' role='img' aria-label='{e(p['aria'])}'><i></i><b>{p['percent']:.1f}%</b></span>"
        for x, y, p in zip(xs, ys, points))
    # Each period's whole slot answers the hover, so the target is far bigger than the dot.
    hits = "".join(f"<div class='lc-hit' tabindex='0' data-tip='{e(p['tip'])}' aria-hidden='true' "
                   f"style='left:{100 * i / n:.2f}%;width:{100 / n:.2f}%'></div>" for i, p in enumerate(points))
    labs = "".join(f"<div class='vc-lab'>{period_label(p)}</div>" for p in points)
    return (f"<figure class='act-chart' style='--h:{plot_height}px'><figcaption><b>{title}</b></figcaption>"
            f"{legend}<div class='vc-plot'><div class='vc-grid'>{grid}</div>"
            f"<div class='lc-area'>{bars}<svg viewBox='0 0 100 100' preserveAspectRatio='none' aria-hidden='true'>"
            f"<polyline points='{line}'/></svg>{dots}{hits}</div>"
            f"<div class='lc-labs' style='--n:{n}'>{labs}</div></div>"
            "<div class='ac-tip' role='tooltip' hidden></div></figure>")


def tier_legend():
    """The tier colours, each with its name, as the activity chart's legend shows them."""
    return "<div class='ac-legend'>" + "".join(f"<span><i class='t{t}'></i>Tier {t} · {CR.C.TIER_NAMES[t].lower()}</span>"
                                               for t in (1, 2, 3)) + "</div>"


def activity_section(section_id, heading, note, families, rows):
    """A heading, a note and one small chart per activity, most servers first: its servers in each period as a share of
    that period's intrusion set. Each chart has its own scale, so a rare activity is not flattened by a common one."""
    shown = lambda value: f"{value:.1f}%" if value else "0%"
    charts = []
    for f in sorted(families, key=lambda f: -sum(r["families"][f] for r in rows)):
        tier = CR.C.TIER[f]
        items = []
        for r in rows:
            n = r["families"][f]
            value = pct(n, r["set"])
            items.append({"from": r["from"], "to": r["to"], "days": r["days"], "value": value,
                          "segments": [(f"t{tier}", value, 0, "")], "top": shown(value),
                          "tip": f"{n:,} of {r['set']:,} servers|in the period's intrusion set showed it",
                          "aria": f"{r['from']} to {r['to']}: {n:,} of {r['set']:,} servers ({shown(value)}) showed {CR.activity_name(f)}"})
        charts.append(column_chart(CR.activity_name(f), f"Tier {tier} · {CR.C.TIER_NAMES[tier].lower()}", "", items, PANEL,
                                   PERCENT_STEPS, lambda v: f"{v:g}%"))
    return (f"<section id='{section_id}'><h2>{e(heading)}</h2><p class='note'>{e(note)} Each column is the share of that "
            "period's intrusion set. Each chart has its own scale; a server counts in every activity it showed.</p>"
            f"<div class='panels'>{''.join(charts)}</div></section>")


def page(rows):
    """The whole page for the counted periods."""
    label = lambda r: f"{r['from']} to {r['to']}"
    set_items, points = [], []
    for r in rows:
        set_items.append({
            "from": r["from"], "to": r["to"], "days": r["days"], "value": r["set"],
            "segments": [(f"t{t}", n, n, f"Tier {t}") for t, n in zip((1, 2, 3), r["tiers"])], "top": f"{r['set']:,}",
            "aria": f"{label(r)}: {r['set']:,} servers in the intrusion set"})
        share = pct(r["nc"], r["t12"])
        points.append({
            "from": r["from"], "to": r["to"], "days": r["days"], "count": r["nc"], "percent": share,
            "tip": f"{r['nc']:,} of {r['t12']:,} servers|Tier 1 or 2 servers with no block and no case",
            "aria": f"{label(r)}: {r['nc']:,} of {r['t12']:,} Tier 1 or 2 servers ({share:.1f}%) had no block and no case"})
    set_chart = column_chart(
        "Servers in the intrusion set",
        "Column height is the number of Oracle database servers with attack activity in that period, split by "
        "the server's tier: the most serious activity seen on it.",
        tier_legend(), set_items, SHORT, COUNT_STEPS, lambda v: f"{v:,}")
    no_case_chart = bars_and_line_chart(
        "Servers with no block and no case as a % of Tier 1 and 2 servers",
        "<div class='ac-legend'><span><i class='nb'></i>Servers, left axis</span>"
        "<span><i class='ln'></i>% of Tier 1 and 2 servers, right axis</span></div>",
        points, LINE)
    # The part of an attack the command-line summary calls "Using the access", then every activity of Tier 2.
    stage_title, stage_note, stage_families = next(s for s in CR.ATTACK_STAGES if s[0] == "Using the access")
    using = activity_section("using", stage_title, stage_note, stage_families, rows)
    tier2 = activity_section("tier2", "Tier 2 activities",
                             "What gives the attacker a foothold, more rights or a way past the protection.",
                             [f for f, t in CR.C.TIER.items() if t == 2], rows)
    cell = lambda n, of: f"{n:,} ({pct(n, of):.1f}%)"
    trs = "".join(
        f"<tr><td>{e(label(r))}</td><td class='num'>{r['t12']:,}</td><td class='num'>{r['nb']:,}</td>"
        f"<td class='num'>{cell(r['cs'], r['t12'])}</td><td class='num'>{cell(r['nc'], r['t12'])}</td></tr>" for r in rows)
    table = ("<div class='scroll'><table><thead><tr><th>Period (UTC)</th><th class='num'>Tier 1 or 2</th><th class='num'>No block</th>"
             "<th class='num'>Case, no block</th><th class='num'>No block, no case</th></tr></thead>"
             f"<tbody>{trs}</tbody></table></div>")
    # Which periods have had the servers LSP shows as blocked counted as blocked.
    with_lsp = sum(r["lsp_list"] for r in rows)
    if with_lsp == len(rows):
        lsp_note = "Servers that LSP shows as blocked in a period count as blocked in it."
    elif with_lsp:
        lsp_note = (f"Servers that LSP shows as blocked count as blocked in {with_lsp} of the {len(rows)} periods so far; "
                    "the other periods use the data lake alone.")
    else:
        lsp_note = "Blocks seen only in LSP are not counted."
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'><title>Attacks by 24-hour period</title>"
            "<link rel='preconnect' href='https://fonts.googleapis.com'><link rel='preconnect' href='https://fonts.gstatic.com' crossorigin>"
            "<link href='https://fonts.googleapis.com/css2?family=Inter+Tight:wght@600;700&family=Inter:wght@400;500;600;700&display=swap' rel='stylesheet'>"
            f"<style>{page_css()}</style></head><body>"
            "<header class='top band'><div class='wrap'><h1>Attacks by 24-hour period</h1>"
            f"<p class='sub'>Oracle database servers · {e(rows[0]['from'])} to {e(rows[-1]['to'])} UTC. "
            "A server counts in every period it was attacked in.</p></div></header>"
            "<main class='band'><div class='wrap'>"
            f"<section id='set'>{set_chart}</section>"
            f"<section id='chart'>{no_case_chart}</section>"
            f"{using}{tier2}"
            "<section id='numbers'><h2>No block, by case</h2>"
            "<p class='note'>Percentages are shares of that period's Tier 1 or 2 servers.</p>"
            f"{table}</section>"
            "<details class='sources'><summary>How this was counted</summary><p>Each period is classified on its own data, so a "
            "server's blocks and cases count only inside that period. A block is a detection on the server in the period with "
            "monitor mode off; a case is a detection of severity 6 or more. No block means the server had no such detection in "
            f"the period. {lsp_note}</p></details>"
            f"</div></main><script>{PAGE_SCRIPT}</script></body></html>")


# --------------------------------------------------------------------------------------------------
def main():
    args = [a for a in sys.argv[1:] if a != "--fresh"]
    if len(args) != 1:
        sys.exit(__doc__)
    fresh = "--fresh" in sys.argv
    run = Path(args[0]).resolve()
    if not (run / "dataset" / "manifest.json").exists():
        sys.exit(f"No dataset in {run / 'dataset'}: run analyze.py for this window first.")
    manifest = json.loads((run / "dataset" / "manifest.json").read_text(encoding="utf-8"))
    start = datetime.fromisoformat(manifest["window_start_utc"]).replace(tzinfo=timezone.utc)
    end = datetime.fromisoformat(manifest["window_end_utc"]).replace(tzinfo=timezone.utc)
    periods = full_days(start, end)
    if not periods:
        sys.exit("The window is shorter than 24 hours, so it has no full period to count.")
    rows = []
    for lo, hi in periods:
        folder = run / "daily" / f"{lo:%Y-%m-%dT%H%MZ}"
        folder.mkdir(parents=True, exist_ok=True)
        label = f"{lo:%Y-%m-%d %H:%M} to {hi:%Y-%m-%d %H:%M}"
        if fresh or not (folder / "dataset" / "hosts.csv").exists():
            A.log(f"{label}: classifying")
            build_period(run, folder, lo, hi)
        write_period_manifest(folder, lo, hi)
        row = count_period(folder, lo, hi)
        rows.append(row)
        A.log(f"{label}: {row['set']:,} servers, {row['t12']:,} Tier 1 or 2, {row['nb']:,} with no block"
              + (f" (LSP moved {row['lsp_moved']:,} to blocked)" if row["lsp_list"] else " (no lsp_blocked.txt yet)"))
    out = run / "reports"
    out.mkdir(exist_ok=True)
    pre = A.report_prefix(run)
    with open(out / f"{pre}daily_counts.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["period_utc", "intrusion_set", "tier_1_or_2", "no_block", "case_no_block", "no_block_no_case",
                    "lsp_list", "lsp_blocked"])
        for (lo, hi), r in zip(periods, rows):
            w.writerow([f"{lo:%Y-%m-%d %H:%M} to {hi:%Y-%m-%d %H:%M}", r["set"], r["t12"], r["nb"], r["cs"], r["nc"],
                        "yes" if r["lsp_list"] else "no", r["lsp_moved"]])
    (out / f"{pre}daily_summary.html").write_text(page(rows), encoding="utf-8")
    print(f"Wrote {pre}daily_summary.html and {pre}daily_counts.csv to {out}")
    print(f"LSP searches: {run / 'daily'}\\<period>\\lsp_check_dsl.json")


if __name__ == "__main__":
    main()
