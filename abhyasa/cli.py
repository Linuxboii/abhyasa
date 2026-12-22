"""Command line for abhyasa."""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .core import SCENARIOS, generate, score
from .term import clean, paint, setup, table


def main(argv=None):
    ap = argparse.ArgumentParser(prog="abhyasa", description="Generate labelled attack logs and score your detections.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show the attack scenarios")
    g = sub.add_parser("generate", help="write auth.log, access.log and truth.json")
    g.add_argument("-o", "--out", default="range", help="output directory (default: range)")
    g.add_argument("-s", "--scenario", action="append", choices=list(SCENARIOS), help="repeatable (default: all)")
    g.add_argument("--seed", type=int, default=1, help="same seed, same logs (default: 1)")
    g.add_argument("--start", help="ISO start time, UTC if no offset (default: one hour before now)")
    g.add_argument("--minutes", type=int, default=60, help="length of the time window (default: 60)")
    g.add_argument("--noise", type=int, default=300, help="normal events to mix in (default: 300)")
    s = sub.add_parser("score", help="compare flagged IPs on stdin or in a file with truth.json")
    s.add_argument("truth")
    s.add_argument("flagged", nargs="?", default="-", help="text containing flagged IPs, - for stdin")
    s.add_argument("--log", choices=["auth", "web"], help="score only attacks in this log")
    s.add_argument("--min-recall", type=float, default=1.0, help="exit 1 below this recall (default: 1.0)")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    for p in sub.choices.values():
        p.add_argument("--no-color", action="store_true", help="disable colour")
    args = ap.parse_args(argv)
    setup(args.no_color)
    try:
        return {"list": do_list, "generate": do_generate, "score": do_score}[args.command](args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"abhyasa: {exc}", file=sys.stderr)
        return 2


def do_list(args):
    print(table(["SCENARIO", "LOG", "ATT&CK", "WHAT IT LOOKS LIKE"],
                [[n, log, tech, text] for n, (_, log, tech, text) in SCENARIOS.items()]))
    return 0


def do_generate(args):
    if args.minutes < 1 or args.noise < 0:
        raise ValueError("--minutes must be at least 1 and --noise cannot be negative")
    if args.start:
        start = datetime.fromisoformat(args.start)
        start = start if start.tzinfo else start.replace(tzinfo=timezone.utc)
    else:
        start = datetime.fromtimestamp(datetime.now().timestamp() - 3600, timezone.utc)
    events, truth = generate(args.scenario or list(SCENARIOS), args.seed, start, args.minutes, args.noise)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for log, name in (("auth", "auth.log"), ("web", "access.log")):
        lines = [e.text for e in events if e.log == log]
        (out / name).write_text("".join(line + "\n" for line in lines))
        print(f"{out / name}: {len(lines)} lines")
    (out / "truth.json").write_text(json.dumps(truth, indent=2) + "\n")
    print(f"{out / 'truth.json'}: {len(truth['attacks'])} attacks, {len(truth['benign_ips'])} benign addresses")
    return 0


def do_score(args):
    truth = json.loads(Path(args.truth).read_text())
    text = sys.stdin.read() if args.flagged == "-" else Path(args.flagged).read_text()
    result = score(truth, re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text), args.log)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(table(["RESULT", "SCENARIO", "ATT&CK", "ADDRESS", "EVENTS"], [
            [paint("caught", "green") if a["detected"] else paint("MISSED", "red", "bold"),
             a["scenario"], a["technique"], a["ip"], a["events"]] for a in result["attacks"]]))
        for ip in result["false_positives"]:
            print(paint(f"false positive: {clean(ip)}", "yellow"))
        for ip in result["unknown"]:
            print(paint(f"not in this data set: {clean(ip)}", "yellow"))
        print(f"\nprecision {result['precision']:.0%}, recall {result['recall']:.0%}")
    return int(result["recall"] < args.min_recall)
