"""Command line: trailhunt scan <paths> [--config cfg.json] [--format text|json|markdown] [--fail-on high]."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .events import load_events
from .report import to_json, to_markdown, to_text
from .rules import SEVERITY_RANK, run_rules


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="trailhunt", description="Hunt for suspicious activity in AWS CloudTrail logs.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan CloudTrail files or folders (.json, .jsonl, .json.gz)")
    s.add_argument("paths", nargs="+")
    s.add_argument("--config", help="JSON file overriding thresholds and allowed regions")
    s.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    s.add_argument("--output", "-o", help="write the report here instead of stdout")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"], default="high",
                   help="exit 1 when any finding is at or above this severity (default: high)")
    a = p.parse_args(argv)

    cfg = json.loads(open(a.config, encoding="utf-8").read()) if a.config else None
    events = load_events(a.paths)
    findings = run_rules(events, cfg)
    render = {"text": to_text, "json": to_json, "markdown": to_markdown}[a.format]
    report = render(findings, len(events))
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)
    if a.fail_on == "never":
        return 0
    bar = SEVERITY_RANK[a.fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= bar for f in findings) else 0
