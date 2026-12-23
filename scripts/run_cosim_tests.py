#!/usr/bin/env python3
"""Run the tests in a YAML testlist through run_cosim and collect the results.

Each test runs in its own directory under the run's output directory:

    <output>/results.json          all results (input to the report)
    <output>/tests/<name>/         run_cosim --output-dir: result.json, Spike commit log,
                                   Pegasus database
    <output>/tests/<name>/run_cosim.log   run_cosim's output

See workloads/riscv-tests.yaml for the testlist format.
"""

import argparse
import concurrent.futures
import copy
import datetime
import fnmatch
import glob
import json
import os
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("ERROR: PyYAML is required: python3 -m pip install -r requirements.txt")

import cosim_report

REPO_DIR = Path(__file__).resolve().parent.parent
DEFAULT_RUN_COSIM = REPO_DIR / "build" / "run_cosim"

# Settings a test can have, and how they combine across defaults, group and test
SCALAR_SETTINGS = {"isa", "ilimit", "timeout", "args", "expect", "note"}
ACCUMULATED_SETTINGS = {"isa_extensions", "ignore"}
MERGED_SETTINGS = {"pegasus_params"}
SETTINGS = SCALAR_SETTINGS | ACCUMULATED_SETTINGS | MERGED_SETTINGS

BUILTIN_DEFAULTS = {
    "isa": None,  # run_cosim's default
    "isa_extensions": [],
    "ignore": [],
    "pegasus_params": {},
    "ilimit": 0,
    "timeout": 600,
    "args": [],
    "expect": None,
    "note": None,
}

# run_cosim statuses (see src/run_cosim.cpp) plus the runner's own
RUNNER_STATUSES = ("TIMEOUT", "CRASH", "NO_RESULT")


# run_cosim processes that are running, so they can be killed on Ctrl-C
_running = set()
_running_lock = threading.Lock()
_stopping = threading.Event()


class TestlistError(Exception):
    pass


def check_keys(where, entry, allowed):
    unknown = set(entry) - allowed
    if unknown:
        raise TestlistError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")


def as_list(where, key, value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    raise TestlistError(f"{where}: '{key}' must be a list")


def param_value(value):
    # YAML turns true/false into booleans; Pegasus expects lowercase strings
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def apply_settings(where, settings, entry):
    """Apply the settings in entry on top of settings (in place)."""
    for key in SCALAR_SETTINGS & set(entry):
        value = entry[key]
        if key == "args":
            value = as_list(where, key, value)
        settings[key] = value
    for key in ACCUMULATED_SETTINGS & set(entry):
        settings[key] = settings[key] + as_list(where, key, entry[key])
    for key in MERGED_SETTINGS & set(entry):
        if not isinstance(entry[key], dict):
            raise TestlistError(f"{where}: '{key}' must be a mapping")
        settings[key] = {**settings[key], **{str(k): param_value(v) for k, v in entry[key].items()}}


def load_testlist(path):
    """Expand a testlist into a list of tests (dicts with name, elf and settings)."""
    path = Path(path).resolve()
    base_dir = path.parent
    with open(path) as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise TestlistError(f"{path}: expected a mapping at the top level")
    check_keys(str(path), data, {"defaults", "groups", "tests"})

    defaults = copy.deepcopy(BUILTIN_DEFAULTS)
    check_keys("defaults", data.get("defaults") or {}, SETTINGS)
    apply_settings("defaults", defaults, data.get("defaults") or {})

    tests = {}

    for i, group in enumerate(data.get("groups") or []):
        where = f"groups[{i}]"
        check_keys(where, group, SETTINGS | {"name", "elfs"})
        where = f"group '{group.get('name', i)}'"
        if "elfs" not in group:
            raise TestlistError(f"{where}: missing 'elfs'")
        settings = copy.deepcopy(defaults)
        apply_settings(where, settings, group)
        elfs = []
        for pattern in as_list(where, "elfs", group["elfs"]):
            elfs += [Path(p) for p in glob.glob(str(base_dir / pattern)) if Path(p).is_file()]
        if not elfs:
            raise TestlistError(f"{where}: 'elfs' matched no files")
        for elf in sorted(set(elfs)):
            name = elf.name
            if name in tests:
                raise TestlistError(f"{where}: test '{name}' is also in group '{tests[name]['group']}'")
            tests[name] = {"name": name, "elf": str(elf), "group": group.get("name"), **copy.deepcopy(settings)}

    for i, entry in enumerate(data.get("tests") or []):
        where = f"tests[{i}]"
        check_keys(where, entry, SETTINGS | {"name", "elf"})
        if "name" not in entry and "elf" not in entry:
            raise TestlistError(f"{where}: needs a 'name' or an 'elf'")
        name = entry.get("name") or Path(entry["elf"]).name
        where = f"test '{name}'"
        if "elf" in entry:
            if name in tests:
                raise TestlistError(f"{where}: already defined (by group '{tests[name]['group']}')")
            elf = (base_dir / entry["elf"]).resolve()
            if not elf.is_file():
                raise TestlistError(f"{where}: ELF {elf} does not exist")
            tests[name] = {"name": name, "elf": str(elf), "group": None, **copy.deepcopy(defaults)}
        elif name not in tests:
            raise TestlistError(f"{where}: no group has this test (give an 'elf' to add a test)")
        apply_settings(where, tests[name], entry)

    return list(tests.values())


def test_isa(test):
    isa = test["isa"]
    if test["isa_extensions"]:
        if isa is None:
            raise TestlistError(f"test '{test['name']}': isa_extensions needs an isa to extend")
        isa = "_".join([isa] + test["isa_extensions"])
    return isa


def build_command(run_cosim, test, output_dir):
    cmd = [str(run_cosim)]
    isa = test_isa(test)
    if isa:
        cmd += ["--isa", isa]
    if test["ilimit"]:
        cmd += ["-i", str(test["ilimit"])]
    if test["ignore"]:
        cmd += ["--ignore", ",".join(test["ignore"])]
    for param, value in sorted(test["pegasus_params"].items()):
        cmd += ["-p", param, value]
    cmd += ["--output-dir", str(output_dir), "--", test["elf"]] + test["args"]
    return cmd


def outcome(status, exit_codes, expect):
    """PASS, FAIL or EXPECTED for a test's status."""
    if expect and status == expect:
        return "EXPECTED"
    if status == "LIMIT" or (status == "MATCH" and exit_codes.get("pegasus") == 0):
        return "PASS"
    return "FAIL"


def run_test(run_cosim, test, tests_dir):
    output_dir = tests_dir / test["name"]
    output_dir.mkdir(parents=True, exist_ok=True)
    result_file = output_dir / "result.json"
    if result_file.exists():
        result_file.unlink()
    cmd = build_command(run_cosim, test, output_dir)

    start = time.monotonic()
    returncode = None
    status = None
    message = ""
    with open(output_dir / "run_cosim.log", "w") as log:
        with _running_lock:
            if _stopping.is_set():
                raise KeyboardInterrupt
            # Own process group, so a timeout can kill run_cosim and anything it started
            proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                    start_new_session=True)
            _running.add(proc)
        try:
            returncode = proc.wait(timeout=test["timeout"])
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            status = "TIMEOUT"
            message = f"Killed after {test['timeout']} s"
        finally:
            with _running_lock:
                _running.discard(proc)
    duration = time.monotonic() - start

    result = None
    if result_file.exists():
        try:
            with open(result_file) as f:
                result = json.load(f)
        except json.JSONDecodeError as ex:
            message = f"Unreadable result.json: {ex}"

    if status is None:
        if returncode is not None and returncode < 0:
            status = "CRASH"
            message = f"run_cosim killed by {signal.Signals(-returncode).name}"
        elif result is None:
            status = "NO_RESULT"
            message = message or f"run_cosim exited with {returncode} without writing result.json"
        else:
            status = result["status"]
            message = result.get("message", "")

    exit_codes = (result or {}).get("exit_code") or {}
    return {
        "name": test["name"],
        "group": test["group"],
        "elf": test["elf"],
        "isa": test_isa(test),
        "ignore": test["ignore"],
        "pegasus_params": test["pegasus_params"],
        "expect": test["expect"],
        "note": test["note"],
        "command": shlex.join(cmd),
        "output_dir": str(output_dir),
        "duration_s": round(duration, 3),
        "returncode": returncode,
        "status": status,
        "outcome": outcome(status, exit_codes, test["expect"]),
        "message": message,
        "result": result,
    }


def describe(test_result):
    """One-line description of a non-passing result."""
    result = test_result["result"] or {}
    mismatch = result.get("mismatch")
    if mismatch:
        return (f"step {mismatch['step']}: {mismatch['category']}:{mismatch['field']} "
                f"Pegasus {mismatch['pegasus']}, Spike {mismatch['spike']}")
    if test_result["status"] == "MATCH":
        codes = result.get("exit_code", {})
        return f"both models failed the test (exit code {codes.get('pegasus')})"
    return test_result["message"].strip().replace("\n", " ")[:160]


def select_tests(tests, filters, rerun_failed):
    if filters:
        tests = [t for t in tests if any(fnmatch.fnmatchcase(t["name"], f) for f in filters)]
    if rerun_failed:
        with open(rerun_failed) as f:
            previous = json.load(f)
        failed = {t["name"] for t in previous["tests"] if t["outcome"] == "FAIL"}
        tests = [t for t in tests if t["name"] in failed]
    return tests


def main():
    parser = argparse.ArgumentParser(
        description="Run a YAML testlist through run_cosim and collect the results.")
    parser.add_argument("testlist", help="YAML testlist")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count(),
                        help="tests to run in parallel (default: %(default)s)")
    parser.add_argument("-o", "--output-dir",
                        help="output directory (default: cosim-runs/<testlist>-<time>)")
    parser.add_argument("--run-cosim", default=str(DEFAULT_RUN_COSIM),
                        help="run_cosim executable (default: %(default)s)")
    parser.add_argument("-f", "--filter", action="append", default=[], metavar="GLOB",
                        help="only run tests whose name matches GLOB (may be repeated)")
    parser.add_argument("--rerun-failed", metavar="RESULTS_JSON",
                        help="only run the tests that failed in an earlier results.json")
    parser.add_argument("-b", "--baseline", metavar="RESULTS_JSON",
                        help="compare the report against an earlier results.json")
    parser.add_argument("--list", action="store_true", help="list the tests and exit")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the run_cosim commands and exit")
    args = parser.parse_args()

    try:
        tests = load_testlist(args.testlist)
        for test in tests:
            test_isa(test)
    except (TestlistError, yaml.YAMLError, OSError) as ex:
        sys.exit(f"ERROR: {args.testlist}: {ex}")

    baseline = None
    if args.baseline:
        try:
            baseline = cosim_report.load_results(args.baseline)
        except (OSError, ValueError) as ex:
            sys.exit(f"ERROR: baseline: {ex}")

    tests = select_tests(tests, args.filter, args.rerun_failed)
    if not tests:
        sys.exit("ERROR: no tests selected")

    if args.list:
        for test in tests:
            print(f"{test['name']:40} {test_isa(test) or '(default ISA)'}")
        print(f"{len(tests)} tests")
        return 0

    stem = Path(args.testlist).stem
    started = datetime.datetime.now()
    if args.output_dir:
        output_dir = Path(args.output_dir)
    else:
        output_dir = Path("cosim-runs") / f"{stem}-{started:%Y%m%d-%H%M%S}"
    output_dir = output_dir.resolve()
    tests_dir = output_dir / "tests"

    run_cosim = Path(args.run_cosim).resolve()
    if args.dry_run:
        for test in tests:
            print(shlex.join(build_command(run_cosim, test, tests_dir / test["name"])))
        return 0
    if not os.access(run_cosim, os.X_OK):
        sys.exit(f"ERROR: run_cosim not found at {run_cosim} (build it, or use --run-cosim)")

    tests_dir.mkdir(parents=True, exist_ok=True)
    print(f"Running {len(tests)} tests with {args.jobs} jobs; output in {output_dir}")

    results = []
    width = len(str(len(tests)))
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run_test, run_cosim, test, tests_dir) for test in tests]
        try:
            for future in concurrent.futures.as_completed(futures):
                r = future.result()
                results.append(r)
                line = f"[{len(results):{width}}/{len(tests)}] {r['outcome']:8} {r['name']}"
                if r["outcome"] != "PASS":
                    line += f"  {r['status']}: {describe(r)}"
                print(line, flush=True)
        except KeyboardInterrupt:
            print("Interrupted: stopping running tests", file=sys.stderr)
            _stopping.set()
            for future in futures:
                future.cancel()
            with _running_lock:
                for proc in _running:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            return 130
    duration = time.monotonic() - start

    order = {test["name"]: i for i, test in enumerate(tests)}
    results.sort(key=lambda r: order[r["name"]])

    summary = {}
    for r in results:
        summary[r["outcome"]] = summary.get(r["outcome"], 0) + 1
    by_status = {}
    for r in results:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1

    results_file = output_dir / "results.json"
    run = {
        "testlist": str(Path(args.testlist).resolve()),
        "run_cosim": str(run_cosim),
        "started": started.isoformat(timespec="seconds"),
        "duration_s": round(duration, 1),
        "summary": {"outcome": summary, "status": by_status},
        "tests": results,
    }
    with open(results_file, "w") as f:
        json.dump(run, f, indent=2)
        f.write("\n")

    print(f"\nFinished in {duration:.1f} s. By status: "
          + ", ".join(f"{n} {s}" for s, n in sorted(by_status.items(), key=lambda x: -x[1])))
    print(f"Results: {results_file}")
    cosim_report.write_report(run, output_dir / "report.md", baseline,
                              args.baseline and str(Path(args.baseline).resolve()))
    return 1 if summary.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
