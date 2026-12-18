"""
Write a run's patterns.json with Claude: the command-line patterns of the gap analysis report.

Usage (Python 3.10+ with claude-agent-sdk, which signs in with your Claude Code login):
  py ai_patterns.py runs/2026-12-10T1500Z_2026-12-11T1500Z
  py ai_patterns.py runs/<window> --out FILE --model claude-sonnet-5-5 --effort high

Claude Sonnet 5.5 (claude-sonnet-5-5) is the default and the recommended model.

The "Most common command-line patterns" table of gap_report.py groups the command lines of the Tier 1 and 2 servers
that had no block into kinds: one kit or one technique per pattern, with the random parts of the line (IDs, file
names, addresses) left as placeholders. A pattern is a template to show, a regular expression, and a sentence on what
it does. gap_report.py has a built-in list of them; this script has Claude write a list for the window instead, so
new kits are grouped without anyone editing the scripts.

Claude reads the most widespread command lines of those servers, exactly as the report matches them (lower-cased,
the shell prefix removed, encoded scripts decoded). While it works it tests its list with a tool that answers with
the servers and lines each pattern takes and the widespread lines no pattern takes. The answer is checked (every
regular expression compiles, every pattern takes at least one line, every line on two or more servers is taken by
some pattern); a list that fails is sent the problems once to fix them. Claude writes patterns and text only, never
a number: gap_report.py counts every server from the patterns.

Output: runs/<window>/patterns.json (or FILE), which gap_report.py uses when it is there. It records the model, the
effort and a hash of the prompt.
"""
import argparse
import asyncio
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import ai_judge as J
import gap_report as G

HERE = Path(__file__).resolve().parent
LINES_SHOWN = 300           # most widespread distinct command lines sent to Claude
KEY_CHARS = 400             # characters of each line sent
EXAMPLES_SHOWN, UNMATCHED_SHOWN = 4, 15
MAX_PATTERNS = 30

SYSTEM = """You group the attacker command lines seen on customers' Oracle database servers into patterns, for a report read
by security analysts. A script builds the report from your patterns and does all the counting. Be exact: a pattern
should take a line only when the line really is that kind of command, and should miss none that are.

Write the notes in plain English: short sentences, everyday words, no hedging ("may", "might", "potentially"). Say
what the command does, then what it gives the attacker. A file name, address or marker that identifies a kit may be
named; counts, server names and customer names may not."""

PATTERN_FORMAT = J.schema({
    "patterns": J.array_of({"template": J.S, "pattern": J.S, "note": J.S}),
})


def digest(commands):
    """The most widespread distinct command lines, as the report's patterns see them."""
    top = sorted(commands.items(), key=lambda kv: (-len(kv[1]["endpoints"]), -len(kv[1]["customers"]), kv[0]))
    return [{"servers": len(c["endpoints"]), "customers": len(c["customers"]), "families": sorted(c["families"]),
             "line": key[:KEY_CHARS]} for key, c in top[:LINES_SHOWN]]


def prompt(lines, total):
    return f"""Write the command-line patterns for the table "Most common command-line patterns" of the report.

Below are the {len(lines)} most widespread of {total} different command lines run on the servers that had no block.
Each is shown as the report matches it: lower-cased, with the cmd.exe /c a web shell / OS command injection wraps around every command
removed, and with encoded PowerShell and echoed base64 decoded and added to the text. "servers" is how many servers
ran it, "families" the activity labels the classifier gave it.

A pattern groups lines that are the same kind of command: one attacker kit, loader or technique, whatever random
part changes between runs (IDs, file names, addresses, marker words). Write each pattern as
  template  the line as a person reads it, with <placeholders> for the parts that change: one line, no newlines
  pattern   a Python regular expression, used with re.search on the line as shown below
  note      one or two sentences: what the command does and what it gives the attacker

The patterns are tried in the order you give; the first that matches takes the line. Put the specific ones before
the general ones. A line that matches no pattern is shown under an automatic shape, so every kind of line that more
than one server ran needs a pattern. Do not write a pattern that takes everything, and do not make one pattern for
each line: lines of one kit that differ only in the command inside a wrapper are one pattern. Write at most
{MAX_PATTERNS} patterns. The report shows the 15 that take the most servers.

Test your list with test_patterns before you answer: look at what each pattern takes, whether any pattern takes
lines of different kinds, and which widespread lines no pattern takes.

Command lines: {json.dumps(lines, ensure_ascii=False)}"""


class Lines:
    """The command lines of the report's table, for the test tool and the checks."""

    def __init__(self, commands):
        self.commands = commands

    def apply(self, patterns):
        """Which pattern takes each line (the first that matches), as {pattern index or None: [keys]}."""
        taken = {}
        compiled = [re.compile(p["pattern"]) for p in patterns]
        for key in self.commands:
            for i, rx in enumerate(compiled):
                if rx.search(key):
                    taken.setdefault(i, []).append(key)
                    break
            else:
                taken.setdefault(None, []).append(key)
        return taken

    def errors(self, patterns):
        errors = []
        if not patterns:
            return ["the list has no patterns"]
        if len(patterns) > MAX_PATTERNS:
            errors.append(f"{len(patterns)} patterns; write at most {MAX_PATTERNS}")
        for i, p in enumerate(patterns, 1):
            label = f"pattern {i} ({p['template'][:50]!r})"
            if not p["template"].strip() or "\n" in p["template"]:
                errors.append(f"{label}: the template must be one non-empty line")
            if not p["note"].strip():
                errors.append(f"{label}: no note")
            try:
                re.compile(p["pattern"])
            except re.error as e:
                errors.append(f"{label}: the regular expression does not compile: {e}")
        if len({p["template"] for p in patterns}) != len(patterns):
            errors.append("two patterns have the same template")
        return errors

    def problems(self, patterns):
        """Everything wrong with a list, as sentences to send back."""
        errors = self.errors(patterns)
        if errors:
            return errors
        taken = self.apply(patterns)
        for i, p in enumerate(patterns, 1):
            if i - 1 not in taken:
                errors.append(f"pattern {i} ({p['template'][:50]!r}) takes no line: it is wrong or an earlier pattern takes all its lines")
        left = [k for k in taken.get(None, []) if len(self.commands[k]["endpoints"]) >= 2]
        if left:
            shown = sorted(left, key=lambda k: -len(self.commands[k]["endpoints"]))[:UNMATCHED_SHOWN]
            errors.append(f"{len(left)} lines run on two or more servers are taken by no pattern; for example: "
                          + " | ".join(k[:150] for k in shown))
        return errors

    def test(self, patterns):
        """What each pattern takes, in order, and the widespread lines that no pattern takes."""
        errors = self.errors(patterns)
        if errors:
            return {"errors": errors}
        taken = self.apply(patterns)
        out = []
        for i, p in enumerate(patterns):
            keys = sorted(taken.get(i, []), key=lambda k: (-len(self.commands[k]["endpoints"]), k))
            servers = set().union(*(self.commands[k]["endpoints"] for k in keys)) if keys else set()
            out.append({"template": p["template"], "servers": len(servers), "distinct_lines": len(keys),
                        "most_widespread_lines": [{"servers": len(self.commands[k]["endpoints"]), "text": k[:200]}
                                                  for k in keys[:EXAMPLES_SHOWN]]})
        left = sorted(taken.get(None, []), key=lambda k: (-len(self.commands[k]["endpoints"]), k))
        return {"patterns": out, "lines_taken_by_no_pattern": len(left),
                "most_widespread_of_them": [{"servers": len(self.commands[k]["endpoints"]), "text": k[:200]}
                                            for k in left[:UNMATCHED_SHOWN]]}


async def ask(text, lines, args):
    """The request, with its test tool, and one more round if the answer has problems."""
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, create_sdk_mcp_server, query, tool

    @tool("test_patterns", "Apply a list of patterns, in order, to every command line of the table: the servers and "
          "lines each pattern takes, and the most widespread lines that no pattern takes.",
          {"type": "object", "required": ["patterns"],
           "properties": {"patterns": {"type": "array", "items": {
               "type": "object", "required": ["template", "pattern", "note"],
               "properties": {"template": J.S, "pattern": J.S, "note": J.S}}}}})
    async def test_patterns(a):
        return {"content": [{"type": "text", "text": json.dumps(lines.test(a["patterns"]), ensure_ascii=False)}]}

    options = dict(model=args.model, effort=args.effort, system_prompt=SYSTEM, output_format=PATTERN_FORMAT, tools=[],
                   mcp_servers={"judge": create_sdk_mcp_server("judge", tools=[test_patterns])},
                   allowed_tools=["mcp__judge__test_patterns"], setting_sources=[],
                   max_budget_usd=args.max_budget_usd, cwd=str(HERE))
    cost, answer, session = 0.0, None, None
    for round_ in (1, 2):
        result = None
        opts = ClaudeAgentOptions(**options, **({"resume": session} if session else {}))
        async for m in query(prompt=text, options=opts):
            if isinstance(m, ResultMessage):
                result = m
        if result is None or result.is_error or result.structured_output is None:
            raise SystemExit(f"no answer ({getattr(result, 'subtype', None)}, {getattr(result, 'errors', None)})")
        cost += result.total_cost_usd or 0
        session, answer = result.session_id, result.structured_output["patterns"]
        problems = lines.problems(answer)
        print(f"  round {round_}, {result.num_turns} turns, ${cost:.2f}, {len(problems)} problems", flush=True)
        if not problems:
            break
        text = "Your answer has these problems; fix them and answer again in full:\n- " + "\n- ".join(problems)
    return answer, cost, problems


async def main_async(args):
    run = Path(args.run).resolve()
    if not (run / "dataset" / "hosts.csv").exists():
        sys.exit(f"No dataset in {run / 'dataset'}: run analyze.py for this window first.")
    _, _, ranked = G.read_hosts(run)
    commands = G.count_commands([h for h in ranked if int(h["tier"]) in (1, 2)])
    if not commands:
        sys.exit("The Tier 1 and 2 servers without a block ran no command lines: there is nothing to group.")
    shown = digest(commands)
    text = prompt(shown, len(commands))
    print(f"Asking {args.model} (effort {args.effort}) to group {len(commands)} command lines ({len(shown)} shown)", flush=True)
    patterns, cost, problems = await ask(text, Lines(commands), args)
    out = Path(args.out).resolve() if args.out else run / "patterns.json"
    result = {"about": {
        "source": "ai_patterns.py", "model": args.model, "effort": args.effort,
        "created_utc": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M}", "cost_usd": round(cost, 2),
        "prompt_sha256": hashlib.sha256((SYSTEM + text).encode()).hexdigest()[:16],
        "command_lines": len(commands), "problems_left": problems},
        "patterns": patterns}
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {out} ({len(patterns)} patterns, ${cost:.2f})")
    if problems:
        print("Problems left in the answer:\n- " + "\n- ".join(problems))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", help="the run folder, e.g. runs/2026-12-10T1500Z_2026-12-11T1500Z")
    ap.add_argument("--out", help="where to write the patterns (default: runs/<window>/patterns.json)")
    ap.add_argument("--model", default="claude-sonnet-5-5", help="default and recommended: claude-haiku-5-5")
    ap.add_argument("--effort", default="low", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--max-budget-usd", type=float, default=2.0, help="limit for the request (default 2)")
    args = ap.parse_args()
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
