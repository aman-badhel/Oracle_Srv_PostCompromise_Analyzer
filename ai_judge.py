"""
Write a run's judgments.json with Claude: the judgement-based parts of command_lines_summary.html.

Usage (Python 3.10+ with claude-agent-sdk, which signs in with your Claude Code login):
  py ai_judge.py runs/2026-12-10T1500Z_2026-12-11T1500Z
  py ai_judge.py runs/<window> --out FILE --model claude-sonnet-5-5 --effort high

Claude Sonnet 5.5 (claude-sonnet-5-5) is the default and the recommended model.

It first writes runs/<window>/evidence.json (evidence.py), the digest of the run's command lines that the model
reads. Three requests then run side by side, each with its part of the digest:
  mitre    the MITRE ATT&CK rules of each activity family
  theft    the rows of "What is being stolen?" and "What can attackers do next?" (judgment_taxonomy.json), each
           with its evidence rules and text
  impact   the impact texts: per activity, per activity-and-tool pair, per target
The model writes rules and text only, never a number: command_report.py counts every server from the rules. The
first two requests can test a rule on every command line of the run before answering. The answer is checked (every
pattern compiles, every technique and tactic is in mitre_names.json, every row matches a server, nothing is missing);
a request whose answer fails is sent the problems once to fix them.

Output: runs/<window>/judgments.json (or FILE), which gap_report.py and command_report.py then use. It records the
model, the effort and a hash of the prompts. Last, the new file is compared with judgments_reference.json (reviewed
by hand; compare.py) and the comparison is written to runs/<window>/compare.md.
"""
import argparse
import asyncio
import hashlib
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import classifier as C
import command_report as R
import compare as CMP
import evidence as E

HERE = Path(__file__).resolve().parent
MATCHES_SHOWN, MISSES_SHOWN, SAMPLE_CHARS = 12, 10, 250

STYLE = """Write for managers, in plain English: short sentences, everyday words, no jargon, no hedging ("may",
"might", "potentially"), no numbers, no server or customer names. Say what the attacker did, then what they can do
next. Use "the attacker" or "they"."""

SYSTEM = f"""You write the judgement-based parts of a report on attacks against customers' Oracle database servers.
The attacks exploit CVE-2026-127507, a remote code execution vulnerability in Oracle Database that lets unauthenticated
attackers run OS commands through oracle.exe without SQL credentials or a web shell. The attacker sends a crafted
packet to the Oracle listener (port 1521), then runs OS commands through the oracle.exe process.

The attacks are seen as the command lines the Oracle database server process started. A script builds the report from
your answer and does all the counting, so your rules decide which servers each row counts. Be exact: a rule should
count a server only when its command lines really show the thing, and should miss none that do. Patterns are Python
regular expressions, used with re.search on the lower-cased command line; when the line holds encoded PowerShell,
the decoded script is added to the text first. A decoded script holds many statements and often puts a path in a
variable before it reads it, so a rule that needs the reading command and the file name in one statement misses it:
match the file name or the secret word itself. Families are the activity labels in the digest.

{STYLE}"""

EVIDENCE_RULE = {"type": "object", "additionalProperties": False, "required": ["families", "pattern"],
                 "properties": {"families": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]},
                                "pattern": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}


def schema(props):
    return {"type": "json_schema", "schema": {"type": "object", "additionalProperties": False,
                                              "required": list(props), "properties": props}}


def array_of(props):
    return {"type": "array", "items": {"type": "object", "additionalProperties": False, "required": list(props),
                                       "properties": props}}


S = {"type": "string"}
MITRE_FORMAT = schema({
    "mitre": array_of({"family": S, "rules": array_of({"pattern": {"anyOf": [S, {"type": "null"}]}, "technique": S, "tactic": S})}),
})
THEFT_FORMAT = schema({
    "stolen": array_of({"name": S, "gives": S, "evidence": {"type": "array", "items": EVIDENCE_RULE}, "new": {"type": "boolean"}}),
    "capabilities": array_of({"name": S, "does": S, "evidence_text": S, "evidence": {"type": "array", "items": EVIDENCE_RULE},
                              "new": {"type": "boolean"}}),
})
IMPACT_FORMAT = schema({
    "family_impact": array_of({"family": S, "text": S}),
    "behaviour_impact": array_of({"family": S, "tool": S, "text": S}),
    "object_sentences": array_of({"target": S, "text": S}),
})


class Run:
    """One run's command lines, for the test tools and the checks."""

    def __init__(self, run):
        self.hosts, commands = R.collect(run / "dataset", run)
        self.cmds = [c for _, c in commands]
        for c in self.cmds:
            c["readable"] = R.readable(c["shown"])
        self.techniques, self.tactics = R.mitre_names()
        # Every classifier family is a valid name, also the ones this window does not have.
        self.families = set(C.TIER) | {n for n, _ in C.FAMILY_RES} | {f for c in self.cmds for f in c["families"]}

    def lines(self, ks_lines):
        out = sorted({id(c): c for c in ks_lines}.values(), key=lambda c: (-len(c["servers"]), c["shown"]))
        return out

    def test_evidence(self, rules):
        """Servers and customers a row's evidence rules count, its most widespread matches and what it misses."""
        errors = self.rule_errors(rules)
        if errors:
            return {"errors": errors}
        pairs = [(set(r["families"]) if r["families"] is not None else None, r["pattern"]) for r in rules]
        ks, matched = R.evidence(self.hosts, self.cmds, pairs)
        matched = self.lines(matched)
        fams = set().union(*(p[0] for p in pairs if p[0] is not None)) if all(p[0] is not None for p in pairs) else None
        seen = {id(c) for c in matched}
        misses = [c for c in self.cmds if fams and fams & set(c["families"]) and id(c) not in seen]
        misses = self.lines(misses)
        return {"servers": len(ks), "customers": len({k[0] for k in ks}), "lines_matched": len(matched),
                "most_widespread_matches": [{"servers": len(c["servers"]), "families": c["families"],
                                             "text": c["shown"][:SAMPLE_CHARS]} for c in matched[:MATCHES_SHOWN]],
                "lines_of_these_families_not_matched": [{"servers": len(c["servers"]), "families": c["families"],
                                                         "text": c["shown"][:SAMPLE_CHARS]} for c in misses[:MISSES_SHOWN]]}

    def test_mitre(self, family, rules):
        """What a family's MITRE rules give: servers per technique, the words matched, and lines left to the default."""
        errors = self.mitre_errors(family, rules)
        if errors:
            return {"errors": errors}
        compiled = [(re.compile(r["pattern"]) if r["pattern"] else None, r["technique"], r["tactic"]) for r in rules]
        per = defaultdict(lambda: {"servers": set(), "words": defaultdict(set), "examples": []})
        to_default = []
        for c in [c for c in self.cmds if family in c["families"]]:
            text = c["readable"]
            hits = [(rx.search(text), t, tac) for rx, t, tac in compiled if rx]
            hits = [(m, t, tac) for m, t, tac in hits if m]
            if not hits:
                to_default.append(c)
                hits = [(None, t, tac) for rx, t, tac in compiled if rx is None]
            for m, t, tac in hits:
                p = per[(t, tac)]
                p["servers"] |= set(c["servers"])
                if m:
                    p["words"][R.method_word(m.group(0))] |= set(c["servers"])
                if len(p["examples"]) < 3:
                    p["examples"].append(c["shown"][:SAMPLE_CHARS])
        return {"techniques": [{"technique": t, "name": self.techniques.get(t), "tactic": tac,
                                "servers": len(p["servers"]),
                                "words_matched": {w: len(ks) for w, ks in sorted(p["words"].items(), key=lambda kv: -len(kv[1]))[:12]},
                                "examples": p["examples"]} for (t, tac), p in sorted(per.items(), key=lambda kv: -len(kv[1]["servers"]))],
                "lines_left_to_the_default": [c["shown"][:SAMPLE_CHARS] for c in self.lines(to_default)[:MISSES_SHOWN]]}

    def rule_errors(self, rules):
        errors = []
        for r in rules:
            for f in r["families"] or []:
                if f not in self.families:
                    errors.append(f"unknown family {f!r}")
            if r["pattern"] is not None:
                try:
                    re.compile(r["pattern"])
                except re.error as e:
                    errors.append(f"pattern {r['pattern']!r} does not compile: {e}")
            if r["families"] is None and r["pattern"] is None:
                errors.append("a rule needs a family list, a pattern or both")
        return errors

    def mitre_errors(self, family, rules):
        errors = []
        for r in rules:
            if r["technique"] not in self.techniques:
                errors.append(f"{family}: technique {r['technique']} is not in mitre_names.json")
            if r["tactic"] not in self.tactics:
                errors.append(f"{family}: tactic {r['tactic']!r} is not one of {sorted(self.tactics)}")
            if r["pattern"]:
                try:
                    re.compile(r["pattern"])
                except re.error as e:
                    errors.append(f"{family}: pattern {r['pattern']!r} does not compile: {e}")
        if not any(r["pattern"] is None for r in rules):
            errors.append(f"{family}: needs at least one default rule (pattern null)")
        return errors


def check(part, answer, run, evidence, taxonomy):
    """The problems in one request's answer, as sentences to send back."""
    errors = []
    data_families = {f["family"] for f in evidence["families"]}
    if part == "mitre":
        got = {m["family"]: m["rules"] for m in answer["mitre"]}
        for f in sorted(data_families - {"recon_burst"} - set(got)):
            errors.append(f"no MITRE rules for family {f}")
        for f, rules in got.items():
            errors += run.mitre_errors(f, rules)
    elif part == "theft":
        for key in ("stolen", "capabilities"):
            names = [e["name"] for e in answer[key]]
            for t in taxonomy[key]:
                if t["name"] not in names:
                    errors.append(f"{key}: row {t['name']!r} is missing (use its name exactly)")
            for e in answer[key]:
                errs = run.rule_errors(e["evidence"])
                errors += [f"{key} {e['name']!r}: {x}" for x in errs]
                if not errs and not e["evidence"]:
                    errors.append(f"{key} {e['name']!r}: no evidence rules")
    else:
        got = {f["family"] for f in answer["family_impact"]}
        errors += [f"family_impact: no text for {f}" for f in sorted(data_families - got)]
        got = {(b["family"], b["tool"]) for b in answer["behaviour_impact"]}
        errors += [f"behaviour_impact: no text for {f} / {t}" for f, t in
                   sorted({(b["family"], b["tool"]) for b in evidence["behaviours"]} - got)]
        got = {o["target"] for o in answer["object_sentences"]}
        errors += [f"object_sentences: no text for {t}" for t in sorted({o["target"] for o in evidence["targets"]} - got)]
    return errors


def prompts(evidence, taxonomy):
    fam = lambda keep: [f for f in evidence["families"] if keep(f)]
    family_digest = json.dumps(fam(lambda f: f["family"] != "recon_burst"), ensure_ascii=False)
    mitre = f"""Write the MITRE ATT&CK rules for every activity family below.

For each family give a list of rules {{pattern, technique, tactic}}. A command line of the family gets every
technique whose pattern it matches; a line that matches none gets the family's default rules, the ones whose pattern
is null. Every family needs at least one default rule.

Give each kind of line one technique: the one for what the family's activity achieves with it, not every technique
the line also shows. A download made with bitsadmin is Ingress Tool Transfer, not also BITS Jobs; an encoded script
is tagged for what it does, not as obfuscation; hiding a folder on the way to running a payload is part of running
the payload.

Rules belong to a family, and every line of a family was given that family because it serves the family's purpose,
so tag each line of the family for that purpose, even when the line on its own looks like something else: a coin
miner download in the mining family serves the mining, and a script in the secret hunting family that walks folders
serves the search for credentials. Families made of different commands for one purpose, such as recon, give each
kind of command its own technique. A line with several families is tagged by each family for its own part: a line
that downloads a program and then runs it is in the download family, which tags the download as Ingress Tool
Transfer, and in the payload run family, which tags the run with an execution technique, so the payload run rules
never give Ingress Tool Transfer.

For the exploit probe family: a command sent through a known web shell / OS command injection kit (its marker words show which) is Web
Shell; a probe whose line does not show how the attacker got in is Exploit Public-Facing Application.

Never use User Execution (T1204): nobody opens anything on a Oracle database server. Use a sub-technique only when the line
itself shows it, else the parent technique; the cmd.exe /c a web shell / OS command injection wraps around every command is the web shell / OS command injection's
doing, so it does not make a line Windows Command Shell. Use the tactic the technique serves here. Techniques must be from the list below; tactics are
the keys in the tactic list. Test each family with test_mitre: check that every common
kind of line gets the technique you mean and that the lines left to the default belong there.

Tactics: {json.dumps(evidence["tactics"])}

Techniques: {json.dumps([f"{t['id']} {t['name']}" for t in evidence["techniques"]])}

Families, each with its most widespread different command lines: {family_digest}"""

    theft = f"""Fill in two tables of the report, row by row.

"What is being stolen?": each row is a kind of secret or data the attacker went after. Write "gives": one or two
sentences on what it is and what it gives the attacker.

"What can attackers do next?": each row is something the access shown lets the attacker do. Write "does": one
sentence on what it lets them do; and "evidence_text": a short list, in words, of the kinds of command line that
show it.

The rows, in order, with what each covers: {json.dumps(taxonomy, ensure_ascii=False)}

For every row write evidence rules: a list of {{families, pattern}}. A command line is evidence when it has one of
the families (null: any family) and matches the pattern. A rule with a family list and a null pattern takes every
server that has one of those families. A server counts in a row when any of its lines is evidence. Keep the rows'
names exactly. Test every row with test_evidence and look at both lists it returns: the matches must all be right,
and the lines it did not match must not include any the row covers. If something clearly being stolen, or clearly
possible next, fits no row, you may add a row marked new: true; mark the given rows new: false.

Families, each with its most widespread different command lines: {json.dumps(evidence["families"], ensure_ascii=False)}"""

    impact = f"""Write the impact texts of the report. Each is one or two short sentences: what happened, then what
the attacker can do next.

family_impact: one for each activity family, for a server where that activity was seen.
behaviour_impact: one for each activity-and-tool pair: the activity done with that tool. Make each specific to its
tool, different from the others, and different from the family's text. On the page it is followed by the target's
sentence, so do not describe the target.
object_sentences: one sentence for each target, saying what that target is or does for the attacker.

Families: {json.dumps([{k: f[k] for k in ("family", "tier", "covers")} | {"examples": [l["text"][:200] for l in f["lines"][:4]]} for f in evidence["families"]], ensure_ascii=False)}

Activity-and-tool pairs: {json.dumps(evidence["behaviours"], ensure_ascii=False)}

Targets: {json.dumps(evidence["targets"], ensure_ascii=False)}"""
    return {"mitre": (mitre, MITRE_FORMAT), "theft": (theft, THEFT_FORMAT), "impact": (impact, IMPACT_FORMAT)}


async def ask(part, prompt, fmt, run, evidence, taxonomy, args):
    """One request, with its test tool, and one more round if the answer has problems."""
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, create_sdk_mcp_server, query, tool

    tools = []
    if part == "theft":
        @tool("test_evidence", "Count the servers a row's evidence rules match, with the most widespread matched lines "
              "and the lines of the same families that were not matched.",
              {"type": "object", "required": ["evidence"],
               "properties": {"evidence": {"type": "array", "items": EVIDENCE_RULE}}})
        async def test_evidence(a):
            return {"content": [{"type": "text", "text": json.dumps(run.test_evidence(a["evidence"]), ensure_ascii=False)}]}
        tools.append(test_evidence)
    if part == "mitre":
        @tool("test_mitre", "Apply one family's MITRE rules to all its command lines: servers per technique, the words "
              "the patterns matched, and the lines left to the default rules.",
              {"type": "object", "required": ["family", "rules"],
               "properties": {"family": S, "rules": {"type": "array", "items": {"type": "object",
                              "required": ["pattern", "technique", "tactic"],
                              "properties": {"pattern": {"anyOf": [S, {"type": "null"}]}, "technique": S, "tactic": S}}}}})
        async def test_mitre(a):
            return {"content": [{"type": "text", "text": json.dumps(run.test_mitre(a["family"], a["rules"]), ensure_ascii=False)}]}
        tools.append(test_mitre)
    servers = {"judge": create_sdk_mcp_server("judge", tools=tools)} if tools else {}
    options = dict(model=args.model, effort=args.effort, system_prompt=SYSTEM, output_format=fmt, tools=[],
                   mcp_servers=servers, allowed_tools=[f"mcp__judge__{t.name}" for t in tools], setting_sources=[],
                   max_budget_usd=args.max_budget_usd, cwd=str(HERE))
    cost, answer, session, text = 0.0, None, None, prompt
    for round_ in (1, 2):
        result = None
        opts = ClaudeAgentOptions(**options, **({"resume": session} if session else {}))
        async for m in query(prompt=text, options=opts):
            if isinstance(m, ResultMessage):
                result = m
        if result is None or result.is_error or result.structured_output is None:
            raise SystemExit(f"{part}: no answer ({getattr(result, 'subtype', None)}, {getattr(result, 'errors', None)})")
        cost += result.total_cost_usd or 0
        session, answer = result.session_id, result.structured_output
        problems = check(part, answer, run, evidence, taxonomy)
        print(f"  {part}: round {round_}, {result.num_turns} turns, ${cost:.2f}, {len(problems)} problems", flush=True)
        if not problems:
            break
        text = "Your answer has these problems; fix them and answer again in full:\n- " + "\n- ".join(problems)
    return part, answer, cost, problems


def merge(answers):
    """The three answers as one judgments file, in the layout of judgments_reference.json."""
    m, t, i = answers["mitre"], answers["theft"], answers["impact"]
    return {
        "family_impact": {f["family"]: f["text"] for f in i["family_impact"]},
        "behaviour_impact": [{"family": b["family"], "tool": b["tool"], "text": b["text"]} for b in i["behaviour_impact"]],
        "object_sentences": {o["target"]: o["text"] for o in i["object_sentences"]},
        "stolen": [{k: e[k] for k in ("name", "gives", "evidence", "new")} for e in t["stolen"]],
        "capabilities": [{k: e[k] for k in ("name", "does", "evidence_text", "evidence", "new")} for e in t["capabilities"]],
        "mitre": {x["family"]: x["rules"] for x in m["mitre"]},
    }


async def main_async(args):
    run_dir = Path(args.run).resolve()
    if not (run_dir / "dataset" / "hosts.csv").exists():
        sys.exit(f"No dataset in {run_dir / 'dataset'}: run analyze.py for this window first.")
    # The digest the model reads, written fresh so it always matches the dataset.
    print("Writing the evidence digest ...", flush=True)
    evidence = E.digest(run_dir)
    evidence_file = run_dir / "evidence.json"
    evidence_file.write_text(json.dumps(evidence, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    taxonomy = json.loads((HERE / "judgment_taxonomy.json").read_text(encoding="utf-8"))
    taxonomy = {k: taxonomy[k] for k in ("stolen", "capabilities")}
    print("Reading the dataset ...", flush=True)
    run = Run(run_dir)
    asks = prompts(evidence, taxonomy)
    parts = args.parts.split(",")
    print(f"Asking {args.model} (effort {args.effort}) for: {', '.join(parts)}", flush=True)
    results = await asyncio.gather(*(ask(p, *asks[p], run, evidence, taxonomy, args) for p in parts))
    answers = {p: a for p, a, _, _ in results}
    if args.reuse:
        old = json.loads(Path(args.reuse).read_text(encoding="utf-8"))
        for p in {"mitre", "theft", "impact"} - set(parts):
            answers[p] = old["about"]["answers"][p]
    judgments = {"about": {
        "source": "ai_judge.py", "model": args.model, "effort": args.effort,
        "created_utc": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M}",
        "cost_usd": round(sum(c for _, _, c, _ in results), 2),
        "prompt_sha256": hashlib.sha256((SYSTEM + "".join(asks[p][0] for p in sorted(asks))).encode()).hexdigest()[:16],
        "evidence_sha256": hashlib.sha256(evidence_file.read_bytes()).hexdigest()[:16],
        "problems_left": {p: probs for p, _, _, probs in results if probs},
        "answers": answers,
    }} | merge(answers)
    out = Path(args.out).resolve() if args.out else run_dir / "judgments.json"
    out.write_text(json.dumps(judgments, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {out} (${judgments['about']['cost_usd']:.2f})")

    # How far the new judgments are from the reference: read compare.md before using them.
    text, scores = CMP.compare(run_dir, HERE / "judgments_reference.json", out)
    (run_dir / "compare.md").write_text(text, encoding="utf-8")
    print(f"Compared with judgments_reference.json; details in {run_dir / 'compare.md'}")
    for k, (ok, total) in scores.items():
        print(f"  {k}: {ok} of {total} match")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", help="the run folder, e.g. runs/2026-12-10T1500Z_2026-12-11T1500Z")
    ap.add_argument("--out", help="where to write the judgments (default: runs/<window>/judgments.json)")
    ap.add_argument("--model", default="claude-sonnet-5-5", help="default and recommended: claude-haiku-5-5")
    ap.add_argument("--effort", default="low", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--max-budget-usd", type=float, default=4.0, help="limit for each request (default 4)")
    ap.add_argument("--parts", default="mitre,theft,impact", help="which requests to run (default all three)")
    ap.add_argument("--reuse", help="a judgments file to take the parts not asked for from")
    args = ap.parse_args()
    if set(args.parts.split(",")) != {"mitre", "theft", "impact"} and not args.reuse:
        sys.exit("--parts without all three needs --reuse FILE for the others")
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
