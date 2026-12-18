"""
Compare two judgments files on one run: how far the summary page built from one differs from the page built from
the other. Used to check judgments.json from ai_judge.py against judgments_reference.json.

Usage:
  py compare.py runs/2026-12-10T1500Z_2026-12-11T1500Z judgments_reference.json runs/<window>/judgments.json [--out FILE]

For every part of the page that comes from the judgments, it compares the servers each row counts, not the wording:
  stolen, capabilities   per row: the servers in both, in one only, and the overlap (shared / either)
  techniques             per technique: the same; and per tactic
  activity tactics       the MITRE tactics in the "What attackers did" table, per activity
  interesting tactics    the MITRE tactic of each row of "Most interesting command lines"
A row matches when its overlap is at least MATCH. The texts are listed side by side to read; they are not scored.
"""
import argparse
import json
from collections import defaultdict
from pathlib import Path

import command_report as R

MATCH = 0.9


def overlap(a, b):
    return len(a & b) / len(a | b) if a | b else 1.0


def measure(hosts, cmds, picked, j):
    """The server sets of every judgement-based row on the page, for one judgments file."""
    R.use_judgments(j)
    _, tactics = R.mitre_names()
    m = {"stolen": {}, "capabilities": {}, "techniques": defaultdict(set), "tactics": defaultdict(set),
         "technique_tactic": {}, "activity_tactics": {}, "interesting_tactics": {}}
    for name, _, pairs in R.STOLEN:
        m["stolen"][name] = R.evidence(hosts, cmds, pairs)[0]
    for name, _, _, pairs in R.CAPABILITIES:
        m["capabilities"][name] = R.evidence(hosts, cmds, pairs)[0]
    for c in cmds:
        # Each technique the line shows, for every activity it belongs to.
        for tech, tac in {p for f in c["families"] for p in R.techniques_of(f, c["shown"].lower())}:
            m["techniques"][tech] |= set(c["servers"])
            m["tactics"][tactics[tac][0]] |= set(c["servers"])
            m["technique_tactic"].setdefault(tech, set()).add(tactics[tac][0])
    families = {f for c in cmds for f in c["families"]}
    for f in families:
        m["activity_tactics"][f] = {tactics[tac][0] for c in cmds if f in c["families"]
                                    for _, tac in R.techniques_of(f, c["shown"].lower())}
    for r in picked:
        key = f"{r['family']} / {r['tool']} / {r['target'] or '-'}"
        m["interesting_tactics"][key] = {tactics[tac][0] for _, tac in R.techniques_of(r["family"], r["c"]["shown"].lower())}
    return m


def row_table(title, a, b, names_b_new=()):
    lines = [f"### {title}", "", "| Row | Reference | Candidate | Both | Overlap | |", "|---|---:|---:|---:|---:|---|"]
    matched = 0
    for name in list(a) + [n for n in b if n not in a]:
        sa, sb = a.get(name, set()), b.get(name, set())
        o = overlap(sa, sb)
        ok = name in a and name in b and o >= MATCH
        matched += ok
        flag = "match" if ok else ("only in candidate" + (" (new)" if name in names_b_new else "") if name not in a
                                   else "missing" if name not in b else "differs")
        lines.append(f"| {name} | {len(sa)} | {len(sb)} | {len(sa & sb)} | {o:.2f} | {flag} |")
    return lines + [""], matched, len(a)


def compare(run, ref_file, cand_file):
    hosts, commands = R.collect(run / "dataset", run)
    cmds = [c for _, c in commands]
    for c in cmds:
        c["readable"] = R.readable(c["shown"])
    ref, cand = (json.loads(Path(f).read_text(encoding="utf-8")) for f in (ref_file, cand_file))
    picked = R.interesting(commands)
    a, b = measure(hosts, cmds, picked, ref), measure(hosts, cmds, picked, cand)
    new = {e["name"] for k in ("stolen", "capabilities") for e in cand.get(k, []) if e.get("new")}
    out, scores = [], {}
    for key, title in (("stolen", "What is being stolen?"), ("capabilities", "What can attackers do next?")):
        lines, ok, total = row_table(title, a[key], b[key], new)
        out += lines
        scores[title] = (ok, total)
    tech_a = {t: s for t, s in a["techniques"].items()}
    tech_b = {t: s for t, s in b["techniques"].items()}
    lines, ok, total = row_table("Techniques (servers per technique)", dict(sorted(tech_a.items(), key=lambda kv: -len(kv[1]))),
                                 dict(sorted(tech_b.items(), key=lambda kv: -len(kv[1]))))
    out += lines
    scores["Techniques"] = (ok, total)
    lines, ok, total = row_table("Tactics (servers per tactic)", dict(sorted(a["tactics"].items())), dict(sorted(b["tactics"].items())))
    out += lines
    scores["Tactics"] = (ok, total)
    for key, title in (("activity_tactics", "Activity table: MITRE tactics"), ("interesting_tactics", "Interesting lines: MITRE tactic")):
        same = [k for k in a[key] if a[key][k] == b[key].get(k)]
        scores[title] = (len(same), len(a[key]))
        out += [f"### {title}: {len(same)} of {len(a[key])} the same", ""]
        out += [f"- {k}: reference {sorted(a[key][k]) or '-'}, candidate {sorted(b[key].get(k, set())) or '-'}"
                for k in sorted(a[key]) if a[key][k] != b[key].get(k)] + [""]
    out += ["### Texts", ""]
    for key in ("family_impact", "object_sentences"):
        for k in sorted(set(ref.get(key, {})) | set(cand.get(key, {}))):
            out.append(f"- **{key} {k}**\n  - reference: {ref.get(key, {}).get(k, '-')}\n  - candidate: {cand.get(key, {}).get(k, '-')}")
    rb = {(x["family"], x["tool"]): x["text"] for x in ref.get("behaviour_impact", [])}
    cb = {(x["family"], x["tool"]): x["text"] for x in cand.get("behaviour_impact", [])}
    for k in sorted(set(rb) | set(cb)):
        out.append(f"- **behaviour {k[0]} / {k[1]}**\n  - reference: {rb.get(k, '-')}\n  - candidate: {cb.get(k, '-')}")
    for key, field in (("stolen", "gives"), ("capabilities", "does")):
        re_, ce = ({e["name"]: e[field] for e in j.get(key, [])} for j in (ref, cand))
        for k in list(re_) + [n for n in ce if n not in re_]:
            out.append(f"- **{key} {k}**\n  - reference: {re_.get(k, '-')}\n  - candidate: {ce.get(k, '-')}")
    head = ["# Judgments compared", "", f"Reference: {ref_file}  ", f"Candidate: {cand_file}", "",
            "| Part | Rows that match |", "|---|---:|"] + [f"| {k} | {ok} of {total} |" for k, (ok, total) in scores.items()] + [""]
    return "\n".join(head + out) + "\n", scores


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run")
    ap.add_argument("reference")
    ap.add_argument("candidate")
    ap.add_argument("--out", help="write the full comparison here (Markdown)")
    args = ap.parse_args()
    text, scores = compare(Path(args.run).resolve(), args.reference, args.candidate)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    for k, (ok, total) in scores.items():
        print(f"{k}: {ok} of {total} match")


if __name__ == "__main__":
    main()
