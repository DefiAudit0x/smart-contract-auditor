#!/usr/bin/env python3
"""Closure verification command: prints the LBS closure report.

Exit code 0 only if Q6 passes (every gate CLOSED with evidence and a
consistent register); exit code 1 while Q6 is GATE FAIL. --json prints
the machine-readable report; --write-register refreshes
w1/lbs/closure_register.json from the code register.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from w1.lbs import closure  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print JSON report")
    parser.add_argument("--write-register", action="store_true",
                        help="rewrite w1/lbs/closure_register.json")
    args = parser.parse_args(argv)
    report = closure.closure_report()
    if args.write_register:
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "w1", "lbs", "closure_register.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(closure.register_json())
        print("wrote " + path)
    if args.json:
        sys.stdout.write(closure.register_json())
    else:
        print("Q6: " + report["q6"])
        print("gates closed: %d/%d  steps closed: %d/%d" % (
            report["gates_closed"], report["gates_total"],
            report["steps_closed"], report["steps_total"]))
        for gate in report["gates"]:
            print("%s %-6s %d/%d steps closed - %s" % (
                gate["gate"], gate["status"], gate["steps_closed"],
                gate["steps_total"], gate["title"]))
        print("decisions pending: " + ", ".join(report["decisions_pending"]))
        print("decisions settled: " + ", ".join(report["decisions_settled"]))
        for problem in report["register_problems"]:
            print("REGISTER PROBLEM: " + problem)
    return 0 if report["q6"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
