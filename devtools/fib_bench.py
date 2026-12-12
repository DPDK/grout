#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

"""
Run the fullview manual tests and collect their per phase rates per commit.

    git rebase -i --exec 'devtools/fib_bench.py run' upstream/main
    devtools/fib_bench.py show

The results are stored in a JSON file keyed by commit so that the table can be
rendered again at any time. The working tree is rebuilt before each run unless
--no-build is given.
"""

import argparse
import functools
import json
import os
import re
import subprocess
import sys
import time

TESTS = {
    "4": "smoke/fib4_fullview_manualtest.sh",
    "6": "smoke/fib6_fullview_manualtest.sh",
}

# Short column headers for the phases reported by fib_inject.
COLUMNS = {
    "inject routes": "route add",
    "delete unused nexthops": "nh del unused",
    "add neighbors with host routes": "neigh add",
    "delete neighbors": "neigh del",
    "delete interface and its neighbors": "iface del",
    "flush static nexthops": "nh flush",
}

HEADER_RE = re.compile(r"^injecting (?P<count>\d+) IPv(?P<af>[46]) routes")
PHASE_RE = re.compile(
    r"^(?P<phase>[a-z]\S*(?: \S+)*?)\s{2,}"
    r"(?P<duration>\d+\.\d+)s"
    r"(?:\s+(?P<rate>\d+\.\d+) op/s)?$"
)


def git(*args):
    return subprocess.run(
        ("git",) + args, check=True, capture_output=True, text=True
    ).stdout.strip()


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save(path, db):
    with open(path, "w") as f:
        json.dump(db, f, indent=2, sort_keys=True)
        f.write("\n")


def parse(output):
    """
    Extract the route count and the phases of a single fib_inject run.
    """
    count = 0
    phases = {}
    for line in output.splitlines():
        header = HEADER_RE.match(line)
        if header:
            count = int(header.group("count"))
            continue
        phase = PHASE_RE.match(line)
        if phase:
            phases[phase.group("phase")] = {
                "duration": float(phase.group("duration")),
                "rate": float(phase.group("rate")) if phase.group("rate") else None,
            }
    return count, phases


def run_test(script, verbose):
    cmd = [script]
    if os.geteuid() != 0:
        cmd.insert(0, "sudo")
    print(f"running {' '.join(cmd)}", flush=True)
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    output = ""
    for line in proc.stdout:
        output += line
        if verbose:
            sys.stdout.write(line)
    if proc.wait() != 0:
        sys.stdout.write(output[-4096:] if not verbose else "")
        raise SystemExit(f"error: {script} failed with status {proc.returncode}")
    return output


def cmd_run(args):
    if git("status", "--porcelain", "--untracked-files=no"):
        print("warning: the working tree has uncommitted changes", file=sys.stderr)
    if args.build:
        subprocess.run(["make", f"-j{os.cpu_count()}"], check=True)

    sha = git("rev-parse", "HEAD")
    db = load(args.db)
    entry = db.setdefault(sha, {})
    entry["subject"] = git("log", "--format=%s", "-1", sha)
    entry["time"] = time.time()
    runs = entry.setdefault("runs", {})

    for af in args.family:
        count, phases = parse(run_test(TESTS[af], args.verbose))
        if not phases:
            raise SystemExit(f"error: no phase found in the output of {TESTS[af]}")
        runs[af] = {"count": count, "phases": phases}
        save(args.db, db)
        for phase, res in phases.items():
            print(f"{sha[:12]} IPv{af} {phase}: {format_value(res)}")


def metric(res):
    """
    Higher is better: the operation rate, or the inverse of the duration for
    the phases that are a single operation.
    """
    if res["rate"] is not None:
        return res["rate"]
    return 1.0 / res["duration"]


def format_value(res):
    if res["rate"] is None:
        return f"{res['duration']:.3f}s"
    if res["rate"] >= 100:
        return f"{res['rate']:.0f}/s"
    return f"{res['rate']:.1f}/s"


def format_delta(res, base):
    ratio = metric(res) / metric(base)
    if ratio >= 10:
        return f"x{ratio:.0f}"
    percent = (ratio - 1) * 100
    return f"{percent:+.0f}%"


def is_ancestor(a, b):
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", a, b],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def sort_commits(shas):
    """
    Oldest commit first. Commits that are not related to each other, including
    those that are not in the repository anymore, keep their run order.
    """

    def compare(a, b):
        if a != b and is_ancestor(a, b):
            return -1
        if a != b and is_ancestor(b, a):
            return 1
        return 0

    return sorted(shas, key=functools.cmp_to_key(compare))


def table(rows):
    """
    Same layout as the grcli tables: an uppercase header, columns padded to
    their widest cell and separated by two spaces.
    """
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    out = []
    for row in rows:
        cells = (f"{cell:<{w}}" for cell, w in zip(row, widths))
        out.append("  ".join(cells).rstrip())
    return "\n".join(out)


def cmd_show(args):
    db = load(args.db)
    if not db:
        raise SystemExit(f"error: no result in {args.db}")
    shas = sort_commits(sorted(db, key=lambda sha: db[sha]["time"]))

    for af in ("4", "6"):
        commits = [sha for sha in shas if af in db[sha].get("runs", {})]
        if not commits:
            continue
        phases = []
        for sha in commits:
            for phase in db[sha]["runs"][af]["phases"]:
                if phase not in phases:
                    phases.append(phase)
        header = ["COMMIT", "SUBJECT"] + [COLUMNS.get(p, p).upper() for p in phases]
        rows = [header]
        base = db[commits[0]]["runs"][af]["phases"]
        for sha in commits:
            run = db[sha]["runs"][af]["phases"]
            row = [sha[:12], db[sha]["subject"][: args.width]]
            for phase in phases:
                res = run.get(phase)
                if res is None:
                    row.append("-")
                elif phase in base and sha != commits[0]:
                    row.append(f"{format_value(res)} {format_delta(res, base[phase])}")
                else:
                    row.append(format_value(res))
            rows.append(row)
        count = db[commits[0]]["runs"][af]["count"]
        print(f"\nIPv{af}, {count} routes, relative to {commits[0][:12]}")
        print(table(rows))


def main():
    root = git("rev-parse", "--show-toplevel")
    parser = argparse.ArgumentParser(
        description=__doc__.strip(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--db",
        default=os.path.join(root, "build/fib_bench.json"),
        help="where the results are stored (default: %(default)s)",
    )
    sub = parser.add_subparsers(required=True)

    run = sub.add_parser("run", help="benchmark the current commit")
    run.add_argument(
        "-4",
        dest="family",
        action="append_const",
        const="4",
        help="only run the IPv4 test",
    )
    run.add_argument(
        "-6",
        dest="family",
        action="append_const",
        const="6",
        help="only run the IPv6 test",
    )
    run.add_argument(
        "-B",
        "--no-build",
        dest="build",
        action="store_false",
        help="do not rebuild before running the tests",
    )
    run.add_argument(
        "-v", "--verbose", action="store_true", help="show the output of the tests"
    )
    run.set_defaults(func=cmd_run)

    show = sub.add_parser("show", help="print the collected results")
    show.add_argument(
        "-w",
        "--width",
        type=int,
        default=30,
        help="truncate commit subjects (default: %(default)s)",
    )
    show.set_defaults(func=cmd_show)

    args = parser.parse_args()
    if getattr(args, "family", None) is None:
        args.family = ["4", "6"]
    os.chdir(root)
    args.func(args)


if __name__ == "__main__":
    main()
