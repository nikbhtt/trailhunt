"""Render findings as text, JSON, or a markdown incident timeline."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta

from .rules import SEVERITY_RANK, Finding

WEIGHT = {"low": 1, "medium": 3, "high": 7, "critical": 15}


@dataclass
class Incident:
    principal: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def start(self):
        return self.findings[0].time

    @property
    def end(self):
        return self.findings[-1].time

    @property
    def score(self) -> int:
        return sum(WEIGHT[f.severity] for f in self.findings)

    @property
    def severity(self) -> str:
        return max((f.severity for f in self.findings), key=SEVERITY_RANK.get)


def group_incidents(findings: list[Finding], gap_minutes: int = 60) -> list[Incident]:
    """Chain findings for the same principal when each is within `gap_minutes` of the last one."""
    gap = timedelta(minutes=gap_minutes)
    open_: dict[str, Incident] = {}
    done: list[Incident] = []
    for f in sorted(findings, key=lambda f: f.time):
        inc = open_.get(f.principal)
        if inc and f.time - inc.end <= gap:
            inc.findings.append(f)
            continue
        if inc:
            done.append(inc)
        open_[f.principal] = Incident(f.principal, [f])
    done.extend(open_.values())
    return sorted(done, key=lambda i: (-i.score, i.start))


def summary(findings: list[Finding]) -> dict:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in ("critical", "high", "medium", "low")}


def to_text(findings: list[Finding], n_events: int) -> str:
    s = summary(findings)
    lines = [f"trailhunt: {n_events} events, {len(findings)} findings "
             f"(critical {s['critical']}, high {s['high']}, medium {s['medium']}, low {s['low']})", ""]
    for f in sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.time)):
        lines.append(f"[{f.severity.upper():8}] {f.rule} {f.time:%Y-%m-%d %H:%M:%S} {f.principal}: {f.title} ({f.detail})")
    return "\n".join(lines) + "\n"


def to_json(findings: list[Finding], n_events: int) -> str:
    return json.dumps({"events": n_events, "summary": summary(findings),
                       "findings": [f.to_dict() for f in findings],
                       "incidents": [{"principal": i.principal, "score": i.score, "severity": i.severity,
                                      "start": i.start.isoformat(), "end": i.end.isoformat(),
                                      "rules": [f.rule for f in i.findings]} for i in group_incidents(findings)]},
                      indent=2)


def to_markdown(findings: list[Finding], n_events: int) -> str:
    s = summary(findings)
    out = ["# trailhunt incident report", "",
           f"{n_events} CloudTrail events scanned. {len(findings)} findings: "
           f"{s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low.", ""]
    incidents = group_incidents(findings)
    if not incidents:
        out.append("No findings.")
        return "\n".join(out) + "\n"
    out += ["| Principal | Severity | Score | Window (UTC) | Findings |", "|---|---|---|---|---|"]
    for i in incidents:
        out.append(f"| {i.principal} | {i.severity} | {i.score} | {i.start:%m-%d %H:%M} to {i.end:%H:%M} | {len(i.findings)} |")
    for i in incidents:
        out += ["", f"## {i.principal} (score {i.score}, {i.severity})", ""]
        for f in i.findings:
            out.append(f"- `{f.time:%H:%M:%S}` **{f.severity}** {f.rule} {f.title}: {f.detail}")
    return "\n".join(out) + "\n"
