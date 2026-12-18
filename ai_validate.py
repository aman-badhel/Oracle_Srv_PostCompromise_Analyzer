"""
Have Claude check the not-blocked command lines of every Tier 1 and Tier 2 family: the gap analysis report's attack-stage
tables and its Unblocked Activity Hosts tabs.

Usage (Python 3.10+ with claude-agent-sdk, which signs in with your Claude Code login):
  py ai_validate.py runs/2026-12-10T1500Z_2026-12-11T1500Z
  py ai_validate.py runs/<window> --out FILE --model claude-sonnet-5-5 --effort high
  py ai_validate.py runs/<window> --only persistence,tunnel     (only these families; the rest of the file is kept)

Claude Sonnet 5.5 (claude-sonnet-5-5) is the default and the recommended model.

Each command line in those tables was given its family (exfiltration, credential dumping, secret theft and so on) by
the classifier's patterns, which can be wrong: a line of the same attack kit, a wrapper, a check that something exists
or a customer's own software can carry a family without showing the behavior. For each family, a request (several when it has many lines) sends Claude
the family's definition and every not-blocked command line of the family (encoded scripts decoded). Claude says for each
line whether the command line itself, as run, does what the definition says, with a one-sentence reason. The answer is
checked (every line judged once, every reason written) and sent back once if a check fails.

Output: runs/<window>/access_validation.json (or FILE), which gap_report.py uses: lines judged not valid are left out of
the not-blocked tables and listed with the reason in reports/access_removed.csv. It records the model, the effort and a
hash of the prompts. Claude writes verdicts and reasons only; gap_report.py does all the counting.
"""
import argparse
import asyncio
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import ai_judge as J
import classifier as C
import gap_report as G

HERE = Path(__file__).resolve().parent
TEXT_CHARS = 800            # characters of each command line sent (encoded scripts decoded)
CHUNK = 60                  # command lines in one request; a family with more is sent in several

SYSTEM = """You check rows of a security report. Each row is a command line that an attacker ran through a customer's
Oracle database server and that Sophos did not block. A classifier labelled it with an attack behavior; you decide whether the
label is right. Be strict and exact: a row stays in the report only when the command line itself shows the behavior.

Write each reason as one plain sentence: say what the command does."""

VERDICT_FORMAT = J.schema({
    "judgments": J.array_of({"id": {"type": "integer"}, "valid": {"type": "boolean"}, "reason": J.S}),
})


def prompt(family, lines):
    """The request for one family. lines: [(line, runs)]."""
    note = C.FAMILY_NOTES[family]
    rows = [{"id": i, "servers": len({ep for ep, _ in runs}), "text": C.decode_payloads(line["shown"])[:TEXT_CHARS]}
            for i, (line, runs) in enumerate(lines)]
    return f"""Behavior: {C.activity_phrase(family)}
Definition: {note}

Below are {len(rows)} command lines the classifier labelled with this behavior. For each, decide whether the command
line itself, as run, does what the definition says: set valid to true only if it clearly does. Use the decoded text of
encoded scripts, which is added after the command line.

Set valid to false when the line only belongs to the same attack but does not do the behavior: reconnaissance or
discovery, a check that something exists, a wrapper or marker that only prints text, a probe of the exploit, the next
step of a different behavior, or a customer's own software. A line that does the behavior but looks unfinished or
harmless on this server is still valid if the command is the one that would do it. Do not require every detail of the
definition to be visible in the text: a command that creates a scheduled task from an XML file in a staging folder
creates a scheduled task, even though the program it starts is inside the file.

Give one sentence of reason for every line, valid or not.

Command lines: {json.dumps(rows, ensure_ascii=False)}"""


def problems(answer, count):
    """What is wrong with an answer, as sentences to send back."""
    got = [j["id"] for j in answer["judgments"]]
    errors = [f"id {i} is not judged" for i in range(count) if i not in got]
    errors += [f"id {i} is judged more than once" for i in sorted({i for i in got if got.count(i) > 1})]
    errors += [f"id {i} is not one of the lines" for i in sorted(set(got) - set(range(count)))]
    errors += [f"id {j['id']} has no reason" for j in answer["judgments"] if not j["reason"].strip()]
    return errors


async def ask(family, lines, args):
    """One family's request, and one more round if the answer has problems."""
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

    text = prompt(family, lines)
    options = dict(model=args.model, effort=args.effort, system_prompt=SYSTEM, output_format=VERDICT_FORMAT, tools=[],
                   mcp_servers={}, setting_sources=[], max_budget_usd=args.max_budget_usd, cwd=str(HERE))
    cost, answer, session, left = 0.0, None, None, []
    for round_ in (1, 2):
        result = None
        opts = ClaudeAgentOptions(**options, **({"resume": session} if session else {}))
        async for m in query(prompt=text, options=opts):
            if isinstance(m, ResultMessage):
                result = m
        if result is None or result.is_error or result.structured_output is None:
            raise SystemExit(f"{family}: no answer ({getattr(result, 'subtype', None)}, {getattr(result, 'errors', None)})")
        cost += result.total_cost_usd or 0
        session, answer = result.session_id, result.structured_output
        left = problems(answer, len(lines))
        print(f"  {family}: {len(lines)} lines, round {round_}, ${cost:.2f}, {len(left)} problems", flush=True)
        if not left:
            break
        text = "Your answer has these problems; fix them and answer again in full:\n- " + "\n- ".join(left)
    return family, prompt(family, lines), answer, cost, left


async def main_async(args):
    run = Path(args.run).resolve()
    if not (run / "dataset" / "hosts.csv").exists():
        sys.exit(f"No dataset in {run / 'dataset'}: run analyze.py for this window first.")
    split, _ = G.access_split(run, G.JUDGED_FAMILIES)
    only = set(args.only.split(",")) if args.only else None
    todo = [(family, no[i:i + CHUNK]) for family, _, no in split if only is None or family in only for i in range(0, len(no), CHUNK)]
    if not todo:
        sys.exit("No not-blocked command lines to check.")
    total = sum(len(no) for _, no in todo)
    print(f"Asking {args.model} (effort {args.effort}) to check {total} command lines in {len(todo)} requests", flush=True)
    results = await asyncio.gather(*(ask(family, no, args) for family, no in todo))

    out = Path(args.out).resolve() if args.out else run / "access_validation.json"
    judgments, prompts, cost, left = [], "", 0.0, {}
    if only and out.exists():
        # With --only, the families not asked for keep the verdicts of the earlier file.
        judgments = [j for j in json.loads(out.read_text(encoding="utf-8"))["judgments"] if j["family"] not in only]
    for (family, no), (_, text, answer, c, errors) in zip(todo, results):
        cost += c
        prompts += text
        if errors:
            left[family] = errors
        verdict = {j["id"]: j for j in answer["judgments"]}
        for i, (line, runs) in enumerate(no):
            # A line the answer left out (after the retry) stays in the report.
            v = verdict.get(i, {"valid": True, "reason": "not judged"})
            judgments.append({"family": family, "key": line["key"], "valid": v["valid"], "reason": v["reason"],
                              "unblocked_runs": len(runs), "servers": len({ep for ep, _ in runs}), "text": line["shown"][:400]})
    result = {"about": {
        "source": "ai_validate.py", "model": args.model, "effort": args.effort,
        "created_utc": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M}", "cost_usd": round(cost, 2) if not only else f"{cost:.2f} for {args.only}",
        "prompt_sha256": hashlib.sha256((SYSTEM + prompts).encode()).hexdigest()[:16],
        "lines_checked": len(judgments), "lines_invalid": sum(not j["valid"] for j in judgments), "problems_left": left},
        "judgments": judgments}
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {out}: {result['about']['lines_invalid']} of {len(judgments)} lines judged not valid (${cost:.2f})")
    for family, errors in left.items():
        print(f"Problems left in {family}:\n- " + "\n- ".join(errors))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", help="the run folder, e.g. runs/2026-12-10T1500Z_2026-12-11T1500Z")
    ap.add_argument("--out", help="where to write the verdicts (default: runs/<window>/access_validation.json)")
    ap.add_argument("--model", default="claude-sonnet-5-5", help="default and recommended: claude-haiku-5-5")
    ap.add_argument("--effort", default="low", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--only", help="check only these families (comma separated, e.g. persistence,tunnel); the others keep "
                    "the verdicts already in the file")
    ap.add_argument("--max-budget-usd", type=float, default=2.0, help="limit for each request (default 2)")
    args = ap.parse_args()
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
