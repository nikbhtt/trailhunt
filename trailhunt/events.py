"""Load CloudTrail records (JSON, JSON lines, .gz) into a flat Event shape."""
from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class Event:
    time: datetime
    principal: str
    principal_type: str
    source: str
    name: str
    region: str
    ip: str
    user_agent: str
    error: str
    raw: dict = field(compare=False, hash=False, repr=False)

    @property
    def failed(self) -> bool:
        return bool(self.error)


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def principal_of(identity: dict[str, Any]) -> tuple[str, str]:
    kind = identity.get("type", "Unknown")
    if kind == "Root":
        return "root", kind
    if identity.get("userName"):
        return identity["userName"], kind
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    if issuer.get("userName"):
        return "role/" + issuer["userName"], kind
    arn = identity.get("arn") or identity.get("principalId") or "unknown"
    return arn.rsplit("/", 1)[-1] if "/" in arn else arn, kind


def to_event(rec: dict[str, Any]) -> Event:
    principal, kind = principal_of(rec.get("userIdentity") or {})
    error = rec.get("errorCode") or ""
    if rec.get("eventName") == "ConsoleLogin":
        outcome = (rec.get("responseElements") or {}).get("ConsoleLogin")
        if outcome == "Failure":
            error = error or "Failed authentication"
    return Event(
        time=parse_time(rec["eventTime"]),
        principal=principal,
        principal_type=kind,
        source=rec.get("eventSource", ""),
        name=rec.get("eventName", ""),
        region=rec.get("awsRegion", ""),
        ip=rec.get("sourceIPAddress", ""),
        user_agent=rec.get("userAgent", ""),
        error=error,
        raw=rec,
    )


def _records_from_text(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        return []
    if text.startswith("{") and '"Records"' in text[:200]:
        return json.loads(text)["Records"]
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def read_records(paths: Iterable[str | Path]) -> list[dict]:
    records: list[dict] = []
    for p in paths:
        p = Path(p)
        files = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for f in files:
            if f.suffix not in {".json", ".gz", ".jsonl"}:
                continue
            data = gzip.decompress(f.read_bytes()).decode() if f.suffix == ".gz" else f.read_text(encoding="utf-8")
            records.extend(_records_from_text(data))
    return records


def load_events(paths: Iterable[str | Path]) -> list[Event]:
    return sorted((to_event(r) for r in read_records(paths)), key=lambda e: e.time)
