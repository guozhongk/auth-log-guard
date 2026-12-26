"""Command-line interface for auth-log-guard."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import build_report, parse_log, render_text


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="auth-log-guard",
        description="Detect SSH brute-force patterns in an OpenSSH auth.log.")
    p.add_argument("logfile", help="path to auth.log (use - for stdin)")
    p.add_argument("--threshold", type=int, default=5,
                   help="failures inside the window that trigger an alert (default: 5)")
    p.add_argument("--window", type=int, default=300,
                   help="sliding window in seconds (default: 300)")
    p.add_argument("--allowlist", type=_csv, default=[],
                   help="comma-separated IPs to exclude from detection")
    p.add_argument("--allow-user", type=_csv, default=[],
                   help="comma-separated usernames to exclude from detection")
    p.add_argument("--year", type=int, default=None,
                   help="year assumed for syslog timestamps without a year")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on-alert", action="store_true",
                   help="exit with status 1 when any alert is found (for cron/CI)")
    args = p.parse_args(argv)

    try:
        text = sys.stdin.read() if args.logfile == "-" else Path(args.logfile).read_text(
            encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: cannot read {args.logfile}: {exc}", file=sys.stderr)
        return 2

    events = parse_log(text, year=args.year)
    report = build_report(events, threshold=args.threshold, window_seconds=args.window,
                          allow_ips=args.allowlist, allow_users=args.allow_user)
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report), end="")
    return 1 if (args.fail_on_alert and report["alerts"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
