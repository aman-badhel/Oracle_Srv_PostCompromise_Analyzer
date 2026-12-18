"""Convert the gap analysis report.md into a standalone report.html (no third-party packages).

Handles what the report uses: headings, paragraphs, "- " bullet lists, pipe tables with \\| escapes,
inline code, **bold** and <br> in table cells. On top of plain conversion it:
- draws the summary's headline numbers (the table that starts with "Servers attacked") as four tiles;
- draws the "Servers by attack stage" table with a tier label and a bar of the three protection outcomes per stage;
- puts the section links in a slim sticky bar;
- makes each #### server entry a collapsible block with rank, hostname and the activities that set its tier
  in its header.
Every number shown is read from report.md.

Usage: py md_to_html.py report.md report.html
"""
import html
import re
import sys

src, dst = sys.argv[1], sys.argv[2]
lines = open(src, encoding="utf-8").read().split("\n")


def inline(text):
    """Markdown inline text -> HTML: `code` spans, \\| unescaped, <br> kept, (T1) as a tier mark, rest escaped."""
    parts = text.split("`")
    out = []
    for i, p in enumerate(parts):
        p = p.replace("\\|", "|")
        if i % 2:
            out.append(f"<code>{html.escape(p)}</code>")
        else:
            s = html.escape(p).replace("&lt;br&gt;", "<br>")
            s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
            s = re.sub(r"\(T([123])\)", r'<span class="tier">T\1</span>', s)
            out.append(s)
    return "".join(out)


def split_row(line):
    cells, cur, i = [], "", 0
    body = line.strip()[1:-1] if line.strip().endswith("|") else line.strip()[1:]
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body) and body[i + 1] == "|":
            cur += "\\|"
            i += 2
            continue
        if body[i] == "|":
            cells.append(cur.strip())
            cur = ""
        else:
            cur += body[i]
        i += 1
    cells.append(cur.strip())
    return cells


used_ids = set()


def slug(text):
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]
    sid, n = base, 1
    while sid in used_ids:  # "Case created in the window" appears once per tier
        n += 1
        sid = f"{base}-{n}"
    used_ids.add(sid)
    return sid


def kpi_tiles(head, row):
    """The summary's headline numbers as tiles. A cell such as "2,368 at 1,669 customers" shows 2,368 large, with
    the column's name and the rest of the cell under it."""
    tones = ["", "ok", "warn", "bad"]
    tiles = []
    for k, (label, cell) in enumerate(zip(head, row)):
        big, _, rest = cell.partition(" ")
        rest = rest.strip("()")
        # A long name with nothing after the number breaks at its comma: "tier 1 or 2," / "no block and no case".
        if not rest and ", " in label:
            label, rest = label.split(", ", 1)
            label += ","
        tiles.append(f'<div class="kpi {tones[k] if k < len(tones) else ""}"><b>{html.escape(big)}</b>'
                     f'<span>{html.escape(label.lower())}' + (f"<br>{html.escape(rest)}" if rest else "") + "</span></div>")
    return '<div class="kpis">' + "".join(tiles) + "</div>"


PROTECTION = [("p-ok", "Saw at least 1 block"), ("p-case", "No block, case raised"), ("p-none", "No block, no case")]


def stage_table(head, data):
    """The "Servers by attack stage" table. A stage such as "Tier 1: Payload or impact" shows a tier label over its
    name and a bar of its three protection outcomes; a share such as "91% (1,266)" shows the server count under it,
    and the last share, no block and no case, is in red."""
    keys = {name: cls for cls, name in PROTECTION}
    t = ['<div class="scroll"><table class="stages"><thead><tr>']
    for c in head:
        key = f'<i class="key {keys[c]}"></i>' if c in keys else ""
        t.append(f'<th class="{"" if c in ("Stage", "Impact") else "num"}">{key}{html.escape(c)}</th>')
    t.append("</tr></thead><tbody>")
    for r in data:
        m = re.match(r"^Tier (\d): (.*)$", r[0])
        tier, name = (m.group(1), m.group(2)) if m else ("", r[0])
        counts = [int(re.search(r"\(([\d,]+)\)", c).group(1).replace(",", "")) for c in r[3:6]]
        whole = sum(counts) or 1
        bar = "".join(f'<i class="{cls}" style="flex:{n}" title="{html.escape(label)}: {n:,} ({round(100 * n / whole)}%)"></i>'
                      for (cls, label), n in zip(PROTECTION, counts) if n)
        shares = [re.sub(r"^(\S+) \(([\d,]+)\)$", r'\1<span class="sm">\2</span>', html.escape(c)) for c in r[3:6]]
        t.append('<tr><td class="stage">' + (f'<span class="chip t{tier}">Tier {tier}</span>' if tier else "")
                 + f'<b>{html.escape(name)}</b><div class="pbar">{bar}</div></td><td class="imp">{inline(r[1])}</td>'
                 f'<td class="num big">{html.escape(r[2])}</td><td class="num">{shares[0]}</td>'
                 f'<td class="num">{shares[1]}</td><td class="num bad">{shares[2]}</td></tr>')
    t.append("</tbody></table></div>")
    return "".join(t)


def is_num(cell):
    # A whole number, with thousands commas, or a percentage; or a count with a number in brackets.
    return bool(re.fullmatch(r"\d{1,3}(,\d{3})+|\d+%?", cell) or re.fullmatch(r"\d+ \(\d+\)(, \d+ \(\d+\))*", cell))


def bullet(text):
    """One list item. Evidence lines and the entry fields get their own markup."""
    m = re.match(r"^`(\d{4}-\d\d-\d\d \d\d:\d\d)` \[([a-z0-9_]+)\] (.*)$", text)
    if m:
        return (f'<li class="ev"><span class="ts">{m.group(1)}</span><span class="fam">{m.group(2)}</span>'
                f'<span class="cmd">{inline(m.group(3))}</span></li>')
    m = re.match(r"^Customer (`[^`]+`), machine (`[^`]+`), region (\S+)$", text)
    if m:
        return (f'<div><dt>Customer</dt><dd>{inline(m.group(1))}</dd></div>'
                f'<div><dt>Machine</dt><dd>{inline(m.group(2))}</dd></div>'
                f'<div><dt>Region</dt><dd>{html.escape(m.group(3))}</dd></div>')
    m = re.match(r"^(Case created in the window|dr_persist_22a at case-creating severity): (.*)$", text)
    if m:
        v = m.group(2)
        bad = v.startswith("no") and not v.startswith("not fired")
        label = "Case in the window" if m.group(1).startswith("Case") else "dr_persist_22a at severity 6+"
        return f'<div><dt>{label}</dt><dd class="{"bad" if bad else ""}">{inline(v)}</dd></div>'
    m = re.match(r"^Blocked in the window by: (.*)$", text)
    if m:
        return f'<div><dt>Blocked in the window by</dt><dd>{inline(m.group(1))}</dd></div>'
    m = re.match(r"^(App pools|Families): (.*)$", text) or re.match(r"^(Seen) (.*)$", text)
    if m:
        return f'<div><dt>{m.group(1)}</dt><dd>{inline(m.group(2))}</dd></div>'
    m = re.match(r"^(.*) \((\d+ endpoints?)\)$", text)
    if m:
        return f'<li>{inline(m.group(1))} <span class="count">{m.group(2)}</span></li>'
    return f"<li>{inline(text)}</li>"


# ---- facts for the opening band, all read from report.md ----
title = next(l[2:] for l in lines if l.startswith("# "))
PAGE_TITLE = "Oracle Post-Compromise: Gap Analysis Report · CVE-2026-127507"
hero = f'<header class="top band"><div class="wrap"><h1>{html.escape(PAGE_TITLE)}</h1></div></header>'

# ---- body ----
# Sections that sit on the first tab, under the summary, instead of getting a tab of their own.
FIRST_PAGE = {"Servers by attack stage", "Methodology"}
body, toc = [], []
i, open_entry, open_list, open_sec = 0, False, None, False


def close_entry():
    global open_entry
    if open_entry:
        body.append("</div></details>")
        open_entry = False


while i < len(lines):
    l = lines[i]
    if not l.strip() or l.startswith("# "):
        i += 1
        continue
    if l.startswith("Inputs: "):
        body.append(f'<details class="sources"><summary>Data sources</summary><p>{inline(l[8:])}</p></details>')
        i += 1
        continue
    if l == "Evidence:":
        body.append('<h5>Evidence</h5>')
        i += 1
        continue
    if l == "---":
        close_entry()
        body.append('<hr class="rule">')
        i += 1
        continue
    m5 = re.match(r"^##### (.*)$", l)
    if m5:
        # A labelled block inside a section, such as what was blocked and what was not.
        text = m5.group(1)
        body.append(f'<h4 class="sub {"none" if "not blocked" in text else "ok"}">{inline(text)}</h4>')
        i += 1
        continue
    m = re.match(r"^(#{2,4}) (.*)$", l)
    if m:
        level, text = len(m.group(1)), m.group(2)
        close_entry()
        if level == 4:
            em = re.match(r"^(\d+)\. (.*) \(([^()]*)\)$", text)
            head = (f'<span class="rank">{em.group(1)}</span><span class="host">{html.escape(em.group(2))}</span>'
                    f'<span class="score">{html.escape(em.group(3))}</span>') if em else inline(text)
            body.append(f'<details class="entry"><summary>{head}</summary><div class="entry-body">')
            open_entry = True
        else:
            hid = slug(text)
            if level == 2 and text not in FIRST_PAGE:
                # Each section is wrapped, so the tabs can show one at a time.
                if open_sec:
                    body.append("</section>")
                body.append('<section class="sec">')
                open_sec = True
            body.append(f'<h{level} id="{hid}">{inline(text)}</h{level}>')
            if level == 2 and text not in FIRST_PAGE:  # short link text: no period, no tier note
                toc.append((hid, re.sub(r" \(Tier .*\)$", "", re.sub(r", \d{4}-\d\d-\d\d .*? UTC", "", text))))
        i += 1
        continue
    if l.startswith("|"):
        rows = []
        while i < len(lines) and lines[i].startswith("|"):
            rows.append(split_row(lines[i]))
            i += 1
        head, data = rows[0], [r for r in rows[1:] if not all(re.fullmatch(r":?-+:?", c) for c in r)]
        if head[0] == "Servers attacked" and data:
            body.append(kpi_tiles(head, data[0]))
            continue
        if head[0] == "Stage" and "Saw at least 1 block" in head:
            body.append(stage_table(head, data))
            continue
        numeric = [all(is_num(r[k]) for r in data if k < len(r)) for k in range(len(head))]
        t = ['<div class="scroll"><table><thead><tr>']
        t += [f'<th class="{"num" if numeric[k] else ""}">{inline(c)}</th>' for k, c in enumerate(head)]
        t.append("</tr></thead><tbody>")
        for r in data:
            t.append("<tr>" + "".join(
                f'<td class="num">{html.escape(c)}</td>' if is_num(c) else f"<td>{inline(c)}</td>" for c in r) + "</tr>")
        t.append("</tbody></table></div>")
        body.append("".join(t))
        continue
    if l.startswith("- "):
        items = []
        while i < len(lines) and lines[i].startswith("- "):
            items.append(bullet(lines[i][2:]))
            i += 1
        if items[0].startswith('<li class="ev"'):
            body.append('<ul class="evidence">' + "".join(items) + "</ul>")
        elif items[0].startswith("<div><dt>"):
            body.append('<dl class="fields">' + "".join(items) + "</dl>")
        else:
            body.append("<ul>" + "".join(items) + "</ul>")
        continue
    body.append(f'<p class="note">{inline(l)}</p>')
    i += 1
close_entry()
if open_sec:
    body.append("</section>")

# One tab per section.
nav = "".join(f'<button type="button" class="tab" role="tab" data-tab="{hid}">{html.escape(text)}</button>' for hid, text in toc)

CSS = """
/* Plain report page: title, sticky section bar, ruled tables, collapsible server entries.
   Colours: white page, ink #10201c, green #00463c for links and families, coral for a missing case. */
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#0b1513);--ink:light-dark(#10201c,#e7efe9);--soft:light-dark(#4f625d,#9fb3ad);--rule:light-dark(#dbe4e1,#22332f);--tint:light-dark(#f3f7f5,#111d1a);--green:light-dark(#00463c,#7fd1b9);--coral:light-dark(#d8432c,#ff6f59);
  --ok:light-dark(#12a150,#3ccf7a);--case:light-dark(#3b7ddd,#6aa3f0);--none:light-dark(#e5484d,#ff6b6f);
  --t1:light-dark(#b4233c,#ff8fa3);--t1bg:light-dark(#fde8ec,#3a1820);--t2:light-dark(#975a00,#f5c26b);--t2bg:light-dark(#fff1d6,#33260f);
  --t3:light-dark(#3d5a80,#a9c1e0);--t3bg:light-dark(#e8eef6,#1a2533)}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Inter,"Segoe UI",system-ui,sans-serif;overflow-x:clip}
.band{padding-left:max(5vw,16px);padding-right:max(5vw,16px)}
.wrap{max-width:1240px}
.top{padding-top:clamp(28px,4vw,48px);padding-bottom:18px}
h1{font:700 clamp(28px,3.2vw,40px)/1.1 "Inter Tight",Inter,"Segoe UI",sans-serif;letter-spacing:-.02em;margin:0;color:var(--ink);max-width:28ch}
.bar{position:sticky;top:0;z-index:2;background:var(--bg);border-bottom:1px solid var(--rule);display:flex;align-items:center;gap:8px}
.bar nav{display:flex;flex-wrap:wrap;gap:0 4px;padding:0;flex:1}
.bar nav .tab{flex:none;font:500 14px Inter,"Segoe UI",sans-serif;color:var(--soft);background:none;border:0;border-bottom:3px solid transparent;border-radius:0;padding:12px 10px 9px;cursor:pointer;white-space:nowrap}
.bar nav .tab:hover{color:var(--ink);background:var(--tint)}
.bar nav .tab.on{color:var(--ink);font-weight:600;border-bottom-color:var(--ink)}
.bar a{flex:none;color:var(--ink);text-decoration:none;font-size:14px}
.bar a:hover{color:var(--green);text-decoration:underline}
.bar button{font:500 14px Inter,"Segoe UI",sans-serif;color:var(--green);background:none;border:1px solid var(--rule);border-radius:6px;padding:6px 12px;cursor:pointer;white-space:nowrap}
.bar button:hover{border-color:var(--green)}
main{padding-top:8px;padding-bottom:64px}
h2{font:700 26px/1.15 "Inter Tight",Inter,"Segoe UI",sans-serif;letter-spacing:-.01em;margin:48px 0 12px;scroll-margin-top:120px;color:var(--ink)}
h3{font:600 18px/1.3 "Inter Tight",Inter,"Segoe UI",sans-serif;margin:28px 0 10px;scroll-margin-top:120px}
h5{font-size:14px;font-weight:600;margin:16px 0 4px}
/* Sections: shown one at a time by the tabs. */
.sec[hidden]{display:none}
hr.rule{border:0;border-top:3px solid var(--green);margin:56px 0 0}
hr.rule + h3{font-size:24px;margin:14px 0 6px}
h4.sub{font:600 16px/1.3 "Inter Tight",Inter,"Segoe UI",sans-serif;margin:26px 0 10px;padding:8px 12px;background:var(--tint);border-left:5px solid var(--rule)}
h4.sub.ok{border-left-color:var(--ok)}
h4.sub.none{border-left-color:var(--none)}
p.note{max-width:75ch;color:var(--soft);margin:0 0 14px}
details.sources{font-size:14px;color:var(--soft);margin:20px 0 0}
details.sources summary{cursor:pointer;width:max-content}
ul{padding-left:20px;max-width:90ch}
li{margin:5px 0}
code{font:13px/1.5 "Cascadia Mono",Consolas,"SF Mono",Menlo,monospace;overflow-wrap:anywhere}
.scroll{overflow-x:auto;margin:4px 0 20px}
table{border-collapse:collapse;width:100%;font-size:14px}
th{text-align:left;font-weight:600;padding:8px 12px 8px 0;border-bottom:1.5px solid var(--ink);white-space:nowrap}
td{padding:9px 12px 9px 0;border-bottom:1px solid var(--rule);vertical-align:top}
th.num,td.num{width:1%;text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;padding-right:20px}
tbody tr:hover td{background:var(--tint)}
.count{font-size:14px;color:var(--soft);white-space:nowrap}
.tier{font-size:13px;font-weight:600;color:var(--soft);margin-left:6px}
details.entry{border-bottom:1px solid var(--rule)}
details.entry:first-of-type{border-top:1px solid var(--rule)}
details.entry>summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:44px minmax(0,1fr) auto;gap:12px;align-items:baseline;padding:11px 4px}
details.entry>summary::-webkit-details-marker{display:none}
details.entry>summary:hover{background:var(--tint)}
.rank{color:var(--soft);font-size:14px;font-variant-numeric:tabular-nums}
.host{font-weight:600}
.host::after{content:" +";color:var(--soft);font-weight:400}
details[open] .host::after{content:" \\2212"}
.score{font-size:14px;color:var(--soft);font-variant-numeric:tabular-nums}
.entry-body{padding:4px 4px 20px 60px}
dl.fields{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 20px;margin:4px 0 0;font-size:15px}
dl.fields div{display:contents}
dt{color:var(--soft)}
dd{margin:0}
dd.bad{color:var(--coral);font-weight:600}
ul.evidence{list-style:none;padding:0;margin:0;max-width:none;font-size:14px}
li.ev{display:grid;grid-template-columns:128px 170px minmax(0,1fr);gap:12px;padding:7px 0;border-top:1px solid var(--rule);margin:0}
.ts{font:13px/1.5 "Cascadia Mono",Consolas,monospace;color:var(--soft);white-space:nowrap}
.fam{color:var(--green);font-weight:600;font-size:13px;overflow-wrap:anywhere}
/* The summary: headline tiles, and the stage table with tier labels and protection bars. */
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:8px 0 8px}
.kpi{border:1px solid var(--rule);border-top:4px solid var(--ink);border-radius:8px;padding:16px 18px}
.kpi.ok{border-top-color:var(--ok)}.kpi.warn{border-top-color:var(--t2)}.kpi.bad{border-top-color:var(--none)}
.kpi b{display:block;font:700 36px/1.1 "Inter Tight",Inter,sans-serif;letter-spacing:-.02em}
.kpi.bad b{color:var(--none)}
.kpi span{display:block;margin-top:6px;color:var(--soft);font-size:14px}
table.stages th{vertical-align:bottom}
table.stages td{padding-top:12px;padding-bottom:12px}
td.stage{width:24%}td.stage b{display:block;font-weight:600}
table.stages td.imp{width:34%;color:var(--soft)}
td.big{font:700 18px/1.3 "Inter Tight",Inter,sans-serif}
td.num .sm{display:block;color:var(--soft);font-size:12.5px}
td.bad{color:var(--none);font-weight:600}td.bad .sm{font-weight:400}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap;margin-bottom:6px}
.chip.t1{color:var(--t1);background:var(--t1bg)}.chip.t2{color:var(--t2);background:var(--t2bg)}.chip.t3{color:var(--t3);background:var(--t3bg)}
.key{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.p-ok{background:var(--ok)}.p-case{background:var(--case)}.p-none{background:var(--none)}
.pbar{display:flex;gap:2px;height:10px;margin-top:10px;max-width:280px}
.pbar i:first-child{border-radius:5px 0 0 5px}.pbar i:last-child{border-radius:0 5px 5px 0}.pbar i:only-child{border-radius:5px}
@media(max-width:900px){.kpis{grid-template-columns:1fr 1fr}}
@media(max-width:600px){table{font-size:13px}th,td{padding:6px 8px 6px 0}.entry-body{padding-left:4px}details.entry>summary{grid-template-columns:32px minmax(0,1fr) auto}
 li.ev{grid-template-columns:minmax(0,1fr);gap:2px}dl.fields{grid-template-columns:minmax(0,1fr);gap:0}dd{margin-bottom:6px}}
@media print{.sec[hidden]{display:block}.bar{display:none}details.entry{break-inside:avoid}.scroll{overflow:visible}}
"""

JS = """{
// Tabs: one section shows at a time. A link to anything inside a section (#id) opens that section's tab. A click on a
// tab moves the page only when it is scrolled past the top of the bar, so the new section starts just under the bar.
const tabs=[...document.querySelectorAll('nav .tab')];
const secs=[...document.querySelectorAll('section.sec')];
const idOf=s=>s.querySelector('h2').id;
let current=null;
function show(id){
  current=id;
  secs.forEach(s=>{s.hidden=idOf(s)!==id;});
  tabs.forEach(t=>{const on=t.dataset.tab===id;t.classList.toggle('on',on);t.setAttribute('aria-selected',on);if(on)t.scrollIntoView({block:'nearest',inline:'nearest'});});
}
function fromHash(){
  const el=location.hash.length>1&&document.getElementById(decodeURIComponent(location.hash.slice(1)));
  const sec=el&&el.closest('section.sec');
  show(sec?idOf(sec):idOf(secs[0]));
  if(el)el.scrollIntoView();
}
tabs.forEach((t,i)=>{
  t.addEventListener('click',()=>{show(t.dataset.tab);history.replaceState(null,'','#'+t.dataset.tab);const top=document.querySelector('header.top').offsetHeight;if(scrollY>top)scrollTo(0,top);});
  t.addEventListener('keydown',e=>{const n=e.key==='ArrowRight'?1:e.key==='ArrowLeft'?-1:0;if(n){const o=tabs[(i+n+tabs.length)%tabs.length];o.focus();o.click();}});
});
addEventListener('hashchange',fromHash);
fromHash();
const btn=document.getElementById('toggle');
btn.addEventListener('click',()=>{const open=btn.dataset.open!=='1';document.querySelectorAll('details.entry').forEach(d=>d.open=open);btn.dataset.open=open?'1':'0';btn.textContent=open?'Collapse all servers':'Expand all servers';});
addEventListener('beforeprint',()=>{secs.forEach(s=>{s.hidden=false;});document.querySelectorAll('details.entry').forEach(d=>d.open=true);});
addEventListener('afterprint',()=>show(current));
}"""

doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(PAGE_TITLE)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@600;700&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>{CSS}</style>
</head>
<body>
{hero}
<div class="bar band"><nav role="tablist">{nav}</nav><button type="button" id="toggle">Expand all servers</button></div>
<main class="band"><div class="wrap">
{chr(10).join(body)}
</div></main>
<script>{JS}</script>
</body>
</html>
"""
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    f.write(doc)
print("wrote", dst, len(doc), "bytes;", sum(1 for b in body if b.startswith('<details class="entry"')), "server entries")
