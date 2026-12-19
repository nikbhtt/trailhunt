"""Detection rules. Each rule looks at the full, time-sorted event list.

Rules are deliberately explainable: every finding names the events that
triggered it, so an analyst can verify it in the console in a minute.
"""
from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta

from .events import Event

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_CONFIG = {
    "allowed_regions": ["ap-south-1", "us-east-1"],
    "failed_login_threshold": 5,
    "failed_login_window_minutes": 10,
    "access_denied_threshold": 10,
    "access_denied_window_minutes": 5,
    "admin_policies": ["AdministratorAccess", "IAMFullAccess", "PowerUserAccess"],
}

TAMPER_EVENTS = {
    "StopLogging": "CloudTrail logging stopped",
    "DeleteTrail": "CloudTrail trail deleted",
    "UpdateTrail": "CloudTrail trail changed",
    "PutEventSelectors": "CloudTrail event selectors changed",
    "DeleteDetector": "GuardDuty detector deleted",
    "StopConfigurationRecorder": "AWS Config recorder stopped",
    "DeleteFlowLogs": "VPC flow logs deleted",
}

POLICY_EVENTS = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy",
                 "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion"}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    principal: str
    events: list[Event] = field(default_factory=list)
    detail: str = ""

    @property
    def time(self):
        return self.events[0].time

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "title": self.title, "principal": self.principal,
                "time": self.time.isoformat(), "detail": self.detail,
                "events": [{"time": e.time.isoformat(), "name": e.name, "region": e.region, "ip": e.ip,
                            "error": e.error} for e in self.events]}


def _req(e: Event) -> dict:
    return e.raw.get("requestParameters") or {}


def root_usage(events, cfg):
    for e in events:
        if e.principal_type == "Root" and e.name != "ConsoleLogin" and not e.failed:
            yield Finding("TH001", "critical", "Root account used", "root", [e], f"{e.name} from {e.ip}")


def console_login_without_mfa(events, cfg):
    for e in events:
        if e.name != "ConsoleLogin" or e.failed:
            continue
        mfa = (e.raw.get("additionalEventData") or {}).get("MFAUsed")
        if mfa != "Yes":
            sev = "critical" if e.principal_type == "Root" else "high"
            yield Finding("TH002", sev, "Console login without MFA", e.principal, [e], f"from {e.ip}")


def failed_login_burst(events, cfg):
    n, win = cfg["failed_login_threshold"], timedelta(minutes=cfg["failed_login_window_minutes"])
    windows: dict[str, deque] = defaultdict(deque)
    fired: set[str] = set()
    for e in events:
        if e.name != "ConsoleLogin" or not e.failed:
            continue
        key = e.ip
        q = windows[key]
        q.append(e)
        while q and e.time - q[0].time > win:
            q.popleft()
        if len(q) >= n and key not in fired:
            fired.add(key)
            users = sorted({x.principal for x in q})
            yield Finding("TH003", "high", "Burst of failed console logins", ", ".join(users), list(q),
                          f"{len(q)} failures from {e.ip} within {cfg['failed_login_window_minutes']} min")


def access_key_created(events, cfg):
    for e in events:
        if e.name == "CreateAccessKey" and not e.failed:
            target = _req(e).get("userName") or e.principal
            if target != e.principal:
                yield Finding("TH004", "high", "Access key created for another user", e.principal, [e],
                              f"{e.principal} created a key for {target}")
            else:
                yield Finding("TH004", "medium", "New access key created", e.principal, [e], f"for {target}")


def _policy_doc(value) -> dict:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def _statements(doc: dict) -> list[dict]:
    st = doc.get("Statement", [])
    return st if isinstance(st, list) else [st]


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


def grants_everything(doc: dict) -> bool:
    return any(s.get("Effect") == "Allow" and "*" in _as_list(s.get("Action", [])) for s in _statements(doc))


def allows_anyone(doc: dict) -> bool:
    for s in _statements(doc):
        principal = s.get("Principal")
        if s.get("Effect") == "Allow" and (principal == "*" or (isinstance(principal, dict)
                                                                and "*" in _as_list(principal.get("AWS", [])))):
            return True
    return False


def admin_policy_change(events, cfg):
    admin = cfg["admin_policies"]
    for e in events:
        if e.name not in POLICY_EVENTS or e.failed:
            continue
        req = _req(e)
        target = req.get("userName") or req.get("roleName") or req.get("groupName") or req.get("policyArn", "")
        arn = req.get("policyArn", "")
        if arn.rsplit("/", 1)[-1] in admin or grants_everything(_policy_doc(req.get("policyDocument"))):
            yield Finding("TH005", "critical", "Admin-level permissions granted", e.principal, [e],
                          f"{e.name} on {target}")
        else:
            yield Finding("TH005", "medium", "IAM policy changed", e.principal, [e], f"{e.name} on {target}")


def logging_tampering(events, cfg):
    for e in events:
        if e.name in TAMPER_EVENTS and not e.failed:
            yield Finding("TH006", "critical", TAMPER_EVENTS[e.name], e.principal, [e], f"in {e.region}")


def unusual_region(events, cfg):
    allowed = set(cfg["allowed_regions"])
    seen: set[tuple[str, str]] = set()
    for e in events:
        if e.region and e.region not in allowed and e.source != "signin.amazonaws.com":
            key = (e.principal, e.region)
            if key not in seen:
                seen.add(key)
                yield Finding("TH007", "medium", "Activity in a region you don't use", e.principal, [e],
                              f"{e.name} in {e.region}")


def access_denied_burst(events, cfg):
    n, win = cfg["access_denied_threshold"], timedelta(minutes=cfg["access_denied_window_minutes"])
    windows: dict[str, deque] = defaultdict(deque)
    fired: set[str] = set()
    for e in events:
        if e.error not in {"AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation"}:
            continue
        q = windows[e.principal]
        q.append(e)
        while q and e.time - q[0].time > win:
            q.popleft()
        if len(q) >= n and e.principal not in fired:
            fired.add(e.principal)
            names = sorted({x.name for x in q})
            yield Finding("TH008", "medium", "Burst of access-denied calls (possible recon)", e.principal, list(q),
                          f"{len(q)} denied calls: {', '.join(names[:5])}")


def security_group_open(events, cfg):
    for e in events:
        if e.name != "AuthorizeSecurityGroupIngress" or e.failed:
            continue
        if "0.0.0.0/0" in json.dumps(_req(e)) or "::/0" in json.dumps(_req(e)):
            yield Finding("TH009", "high", "Security group opened to the internet", e.principal, [e],
                          f"group {_req(e).get('groupId', '?')}")


def s3_public(events, cfg):
    for e in events:
        if e.failed:
            continue
        req = _req(e)
        bucket = req.get("bucketName", "?")
        if e.name == "PutBucketAcl" and "AllUsers" in json.dumps(req):
            yield Finding("TH010", "high", "S3 bucket ACL made public", e.principal, [e], bucket)
        elif e.name == "PutBucketPolicy" and allows_anyone(_policy_doc(req.get("bucketPolicy"))):
            yield Finding("TH010", "high", "S3 bucket policy allows everyone", e.principal, [e], bucket)
        elif e.name in {"DeletePublicAccessBlock", "DeleteBucketPublicAccessBlock"}:
            yield Finding("TH010", "high", "S3 public access block removed", e.principal, [e], bucket)


RULES = [root_usage, console_login_without_mfa, failed_login_burst, access_key_created, admin_policy_change,
         logging_tampering, unusual_region, access_denied_burst, security_group_open, s3_public]


def run_rules(events: list[Event], config: dict | None = None) -> list[Finding]:
    cfg = {**DEFAULT_CONFIG, **(config or {})}
    found = [f for rule in RULES for f in rule(events, cfg)]
    return sorted(found, key=lambda f: (f.time, -SEVERITY_RANK[f.severity]))
