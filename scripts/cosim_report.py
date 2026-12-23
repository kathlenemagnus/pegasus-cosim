#!/usr/bin/env python3
"""Summarize a run_cosim_tests.py results.json as a Markdown report.

Failing tests are grouped by signature: for a difference, its category, field and the
instruction it happened on; otherwise the kind of failure. Groups are sorted by the
number of tests. Each group has a detail section with the differing values from both
models side by side, the last instructions before the difference, the affected tests
and a command to reproduce it.

With --baseline (an earlier results.json), the report also lists new failures, fixed
tests and tests that fail differently.
"""

import argparse
import json
import re
import sys
from pathlib import Path

# Tests listed in a group's summary table before the rest are folded away
MAX_TESTS_INLINE = 8
# Distinct value pairs shown for a group (all values are in its list of tests)
MAX_VALUE_PAIRS = 5


def load_results(path):
    with open(path) as f:
        results = json.load(f)
    if "tests" not in results:
        raise ValueError(f"{path} is not a run_cosim_tests.py results.json")
    return results


def mnemonic(disasm):
    return disasm.split()[0] if disasm and disasm.split() else ""


def normalize_field(field):
    # Memory fields name the address ("value @ 0x80001000"): group them by what differs
    return field.split(" @ ")[0]


def normalize_message(message):
    """First line of an error message, without the details that differ between tests."""
    line = message.strip().splitlines()[0] if message.strip() else ""
    line = re.sub(r"^Exception on step \d+: ", "", line)
    line = re.sub(r"/\S+", "<path>", line)
    line = re.sub(r"0x[0-9a-fA-F]+", "0x…", line)
    return line[:120]


def signature(test):
    """(key, description) of a failing test: tests with the same key form a group."""
    result = test.get("result") or {}
    mismatch = result.get("mismatch")
    status = test["status"]
    if mismatch:
        field = normalize_field(mismatch["field"])
        history = result.get("history") or []
        last = history[-1] if history else {}
        insn = (mnemonic(last.get("pegasus", {}).get("disasm"))
                or mnemonic(last.get("spike", {}).get("disasm")) or "?")
        what = mismatch["category"] if field == mismatch["category"] else f"{mismatch['category']}:{field}"
        return f"{what} on {insn}", f"`{what}` differs on `{insn}`"
    if status == "MATCH":
        return "exit: both fail", "Both models fail the test (same instructions, nonzero exit code)"
    if status == "EXIT_DIFF":
        return "exit: codes differ", "Exit codes differ"
    if status in ("PEGASUS_ERROR", "SPIKE_ERROR", "ERROR"):
        message = normalize_message(test["message"])
        return f"{status}: {message}", f"{status}: {message}"
    if status == "CRASH":
        return f"CRASH: {test['message']}", f"Crash: {test['message']}"
    return status, status


def md(text):
    """Text for a Markdown table cell."""
    return str(text).replace("\t", " ").replace("|", "\\|").replace("\n", " ")


def code(text):
    text = md(text)
    return f"`{text}`" if text else ""


def anchor(index):
    return f"group-{index}"


def compare_to_baseline(tests, baseline):
    """Per-test change since the baseline: 'new', 'changed' or None; plus fixed and new-test lists."""
    before = {t["name"]: t for t in baseline["tests"]}
    change = {}
    fixed = []
    added = []
    for test in tests:
        old = before.get(test["name"])
        if old is None:
            added.append(test)
            change[test["name"]] = None
            continue
        if test["outcome"] == "FAIL" and old["outcome"] != "FAIL":
            change[test["name"]] = "new"
        elif test["outcome"] == "FAIL" and signature(old)[0] != signature(test)[0]:
            change[test["name"]] = "changed"
        else:
            change[test["name"]] = None
        if old["outcome"] == "FAIL" and test["outcome"] != "FAIL":
            fixed.append((test, old))
    return change, fixed, added


def build_groups(tests):
    groups = {}
    for test in tests:
        if test["outcome"] != "FAIL":
            continue
        key, title = signature(test)
        group = groups.setdefault(key, {"key": key, "title": title, "tests": []})
        group["tests"].append(test)
    return sorted(groups.values(), key=lambda g: (-len(g["tests"]), g["key"]))


def value_pairs(group):
    """Distinct (field, Pegasus value, Spike value) of a group, most common first."""
    pairs = {}
    for test in group["tests"]:
        mismatch = (test.get("result") or {}).get("mismatch")
        if mismatch:
            key = (mismatch["field"], mismatch["pegasus"], mismatch["spike"])
        elif test["status"] == "MATCH":
            codes = test["result"].get("exit_code", {})
            key = ("exit code", codes.get("pegasus"), codes.get("spike"))
        elif test["status"] == "EXIT_DIFF":
            codes = test["result"].get("exit_code", {})
            key = ("exit code", codes.get("pegasus"), codes.get("spike"))
        else:
            message = test["message"].strip().splitlines()[0] if test["message"].strip() else ""
            # Show an error under the model that raised it
            key = ("message", "", message) if test["status"] == "SPIKE_ERROR" else ("message", message, "")
        pairs.setdefault(key, []).append(test)
    return sorted(pairs.items(), key=lambda p: -len(p[1]))


def test_list(tests, change, limit=MAX_TESTS_INLINE):
    names = [t["name"] + (" (new)" if change.get(t["name"]) == "new" else "") for t in tests]
    shown = ", ".join(names[:limit])
    if len(names) > limit:
        shown += f", … {len(names) - limit} more"
    return md(shown)


def history_table(test):
    result = test.get("result") or {}
    history = result.get("history") or []
    if not history:
        return []
    mismatch_step = (result.get("mismatch") or {}).get("step")
    lines = [
        "| Step | PC | Opcode | Pegasus | Spike | Next PC (Pegasus) | Next PC (Spike) |",
        "|---:|---|---|---|---|---|---|",
    ]
    for h in history:
        p, s = h.get("pegasus", {}), h.get("spike", {})
        pc = code(p.get("pc")) if p.get("pc") == s.get("pc") else f"{code(p.get('pc'))} / {code(s.get('pc'))}"
        opcode = (code(p.get("opcode")) if p.get("opcode") == s.get("opcode")
                  else f"{code(p.get('opcode'))} / {code(s.get('opcode'))}")
        step = f"**{h['step']}**" if h["step"] == mismatch_step else str(h["step"])
        next_p = code(p.get("next_pc"))
        next_s = code(s.get("next_pc"))
        if p.get("next_pc") != s.get("next_pc"):
            next_p, next_s = f"**{next_p}**", f"**{next_s}**"
        lines.append(f"| {step} | {pc} | {opcode} | {code(p.get('disasm'))} | {code(s.get('disasm'))} "
                     f"| {next_p} | {next_s} |")
    return lines


def group_section(index, group, change):
    tests = group["tests"]
    example = tests[0]
    result = example.get("result") or {}
    new = sum(1 for t in tests if change.get(t["name"]) == "new")
    lines = [f'<a id="{anchor(index)}"></a>', "",
             f"### {index}. {group['title']} — {len(tests)} test{'s' if len(tests) != 1 else ''}"
             + (f" ({new} new)" if new else ""), ""]

    pairs = value_pairs(group)
    lines += ["| Field | Pegasus | Spike | Tests |", "|---|---|---|---|"]
    for (field, pegasus, spike), pair_tests in pairs[:MAX_VALUE_PAIRS]:
        lines.append(f"| {md(field)} | {code(pegasus)} | {code(spike)} | "
                     f"{len(pair_tests)}: {test_list(pair_tests, change)} |")
    lines.append("")
    if len(pairs) > MAX_VALUE_PAIRS:
        rest = sum(len(t) for _, t in pairs[MAX_VALUE_PAIRS:])
        more = len(pairs) - MAX_VALUE_PAIRS
        lines += [f"{more} more value pair{'s' if more != 1 else ''} ({rest} test{'s' if rest != 1 else ''}) "
                  "in the list of tests below.", ""]

    notes = {}
    for test in tests:
        if test.get("note"):
            notes.setdefault(test["note"], []).append(test)
    for note, note_tests in notes.items():
        lines += [f"> Note for {test_list(note_tests, {})}: {md(note)}", ""]

    mismatch = result.get("mismatch")
    where = f" at step {mismatch['step']}" if mismatch else ""
    lines += [f"Example: **{md(example['name'])}**{where}. {md(example['message'])}".rstrip(), ""]
    history = history_table(example)
    if history:
        lines += [f"Last {len(result['history'])} instructions:", ""] + history + [""]
    lines += ["Reproduce:", "", "```sh", example["command"], "```", "",
              f"Output: `{example['output_dir']}`", ""]

    lines += ["<details><summary>All tests in this group</summary>", "",
              "| Test | Step | Pegasus | Spike |", "|---|---:|---|---|"]
    for test in tests:
        m = (test.get("result") or {}).get("mismatch")
        flag = " (new)" if change.get(test["name"]) == "new" else ""
        if m:
            lines.append(f"| {md(test['name'])}{flag} | {m['step']} | {code(m['pegasus'])} | {code(m['spike'])} |")
        else:
            codes = (test.get("result") or {}).get("exit_code") or {}
            lines.append(f"| {md(test['name'])}{flag} | | {code(codes.get('pegasus'))} | {code(codes.get('spike'))} |")
    lines += ["", "</details>", ""]
    return lines


def build_report(results, baseline=None, baseline_path=None):
    tests = results["tests"]
    groups = build_groups(tests)
    change, fixed, added = compare_to_baseline(tests, baseline) if baseline else ({}, [], [])
    counts = {o: sum(1 for t in tests if t["outcome"] == o) for o in ("PASS", "FAIL", "EXPECTED")}

    lines = ["# Co-simulation report", ""]
    lines += [f"- Testlist: `{results.get('testlist', '?')}`",
              f"- Started: {results.get('started', '?')} ({results.get('duration_s', '?')} s)",
              f"- run_cosim: `{results.get('run_cosim', '?')}`"]
    if baseline:
        lines.append(f"- Baseline: `{baseline_path}` (started {baseline.get('started', '?')})")
    lines.append("")

    lines += ["## Summary", "",
              "| Tests | Pass | Fail | Expected | Failure groups |", "|---:|---:|---:|---:|---:|",
              f"| {len(tests)} | {counts['PASS']} | {counts['FAIL']} | {counts['EXPECTED']} | {len(groups)} |", ""]
    if baseline:
        new = sum(1 for v in change.values() if v == "new")
        changed = sum(1 for v in change.values() if v == "changed")
        lines += [f"Since the baseline: **{new} new failure{'s' if new != 1 else ''}**, "
                  f"{len(fixed)} fixed, {changed} failing differently, {len(added)} not in the baseline.", ""]

    if groups:
        lines += ["## Failures by signature", ""]
        header = "| # | Signature | Tests |" + (" New |" if baseline else "") + " Example: Pegasus | Spike |"
        lines += [header, "|---:|---|---:|" + ("---:|" if baseline else "") + "---|---|"]
        for i, group in enumerate(groups, 1):
            (field, pegasus, spike), _ = value_pairs(group)[0]
            new = sum(1 for t in group["tests"] if change.get(t["name"]) == "new")
            example = (f"{code(pegasus)} | {code(spike)}" if field != "message"
                       else f"{md(pegasus)[:80]} | {md(spike)[:80]}")
            lines.append(f"| {i} | [{md(group['key'])}](#{anchor(i)}) | {len(group['tests'])} |"
                         + (f" {new or ''} |" if baseline else "") + f" {example} |")
        lines.append("")

    if baseline and (fixed or any(change.values())):
        lines += ["## Changes since the baseline", ""]
        new_tests = [t for t in tests if change.get(t["name"]) == "new"]
        if new_tests:
            lines += ["**New failures**", "", "| Test | Signature | Was |", "|---|---|---|"]
            before = {t["name"]: t for t in baseline["tests"]}
            for test in new_tests:
                lines.append(f"| {md(test['name'])} | {md(signature(test)[0])} | {before[test['name']]['outcome']} |")
            lines.append("")
        if fixed:
            lines += ["**Fixed**", "", "| Test | Was | Now |", "|---|---|---|"]
            for test, old in fixed:
                lines.append(f"| {md(test['name'])} | {md(signature(old)[0])} | {test['outcome']} |")
            lines.append("")
        changed_tests = [t for t in tests if change.get(t["name"]) == "changed"]
        if changed_tests:
            before = {t["name"]: t for t in baseline["tests"]}
            lines += ["**Failing differently**", "", "| Test | Was | Now |", "|---|---|---|"]
            for test in changed_tests:
                lines.append(f"| {md(test['name'])} | {md(signature(before[test['name']])[0])} "
                             f"| {md(signature(test)[0])} |")
            lines.append("")

    if groups:
        lines += ["## Failure details", ""]
        for i, group in enumerate(groups, 1):
            lines += group_section(i, group, change)

    expected = [t for t in tests if t["outcome"] == "EXPECTED"]
    if expected:
        lines += ["## Expected failures", "", "| Test | Status | Difference | Note |", "|---|---|---|---|"]
        for test in expected:
            lines.append(f"| {md(test['name'])} | {test['status']} | {md(signature(test)[0])} "
                         f"| {md(test.get('note') or '')} |")
        lines.append("")

    return "\n".join(lines), groups, change, fixed


def print_summary(results, groups, change, fixed, baseline, report_path, out=sys.stdout):
    tests = results["tests"]
    counts = {o: sum(1 for t in tests if t["outcome"] == o) for o in ("PASS", "FAIL", "EXPECTED")}
    print(f"{len(tests)} tests: {counts['PASS']} pass, {counts['FAIL']} fail, {counts['EXPECTED']} expected",
          file=out)
    if baseline:
        new = sum(1 for v in change.values() if v == "new")
        changed = sum(1 for v in change.values() if v == "changed")
        added = sum(1 for t in tests if t["name"] not in {b["name"] for b in baseline["tests"]})
        print(f"Since the baseline: {new} new failures, {len(fixed)} fixed, {changed} failing differently, "
              f"{added} not in the baseline", file=out)
    if groups:
        print(f"\nFailures by signature ({len(groups)} group{'s' if len(groups) != 1 else ''}):", file=out)
        width = max(len(str(len(g["tests"]))) for g in groups)
        for group in groups:
            new = sum(1 for t in group["tests"] if change.get(t["name"]) == "new")
            examples = ", ".join(t["name"] for t in group["tests"][:3])
            more = f", +{len(group['tests']) - 3}" if len(group["tests"]) > 3 else ""
            print(f"  {len(group['tests']):>{width}}  {group['key']}"
                  + (f"  [{new} new]" if new else "") + f"  ({examples}{more})", file=out)
    if fixed:
        print(f"\nFixed: {', '.join(t['name'] for t, _ in fixed)}", file=out)
    if report_path:
        print(f"\nReport: {report_path}", file=out)


def write_report(results, report_path, baseline=None, baseline_path=None, out=sys.stdout):
    text, groups, change, fixed = build_report(results, baseline, baseline_path)
    with open(report_path, "w") as f:
        f.write(text)
    print_summary(results, groups, change, fixed, baseline, report_path, out)


def main():
    parser = argparse.ArgumentParser(description="Write a Markdown report for a run_cosim_tests.py run.")
    parser.add_argument("results", help="results.json from run_cosim_tests.py")
    parser.add_argument("-b", "--baseline", help="results.json of an earlier run to compare against")
    parser.add_argument("-o", "--output", help="report file (default: report.md next to the results)")
    args = parser.parse_args()

    try:
        results = load_results(args.results)
        baseline = load_results(args.baseline) if args.baseline else None
    except (OSError, ValueError) as ex:
        sys.exit(f"ERROR: {ex}")
    report_path = Path(args.output) if args.output else Path(args.results).resolve().parent / "report.md"
    write_report(results, report_path, baseline, args.baseline and str(Path(args.baseline).resolve()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
