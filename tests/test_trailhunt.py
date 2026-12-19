import gzip
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))

from make_examples import main as make_examples  # noqa: E402
from trailhunt.cli import main as cli  # noqa: E402
from trailhunt.events import load_events, principal_of, to_event  # noqa: E402
from trailhunt.report import group_incidents, to_markdown  # noqa: E402
from trailhunt.rules import allows_anyone, grants_everything, run_rules  # noqa: E402


def rec(name, t="2026-12-02T10:00:00Z", ident=None, region="ap-south-1", **extra):
    r = {"eventTime": t, "eventName": name, "eventSource": "x.amazonaws.com", "awsRegion": region,
         "sourceIPAddress": "203.0.113.5", "userIdentity": ident or {"type": "IAMUser", "userName": "asha"}}
    r.update(extra)
    return r


def rules_of(records, cfg=None):
    return [f.rule for f in run_rules(sorted(map(to_event, records), key=lambda e: e.time), cfg)]


@pytest.fixture(scope="module")
def examples(tmp_path_factory):
    d = tmp_path_factory.mktemp("ex")
    make_examples(d)
    return d


def test_baseline_day_is_quiet(examples):
    events = load_events([examples / "baseline.json"])
    assert len(events) > 100
    assert run_rules(events) == []


def test_attack_story_is_found_in_order(examples):
    found = run_rules(load_events([examples / "incident.json"]))
    assert [f.rule for f in found] == ["TH003", "TH002", "TH008", "TH004", "TH005", "TH006", "TH007", "TH009", "TH010"]
    assert {f.severity for f in found if f.rule in {"TH005", "TH006"}} == {"critical"}


def test_reads_gzip_jsonl_and_folders(tmp_path):
    lines = "\n".join(json.dumps(rec("ListBuckets", t=f"2026-12-02T10:0{i}:00Z")) for i in range(3))
    (tmp_path / "a.jsonl.gz").write_bytes(gzip.compress(lines.encode()))
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.json").write_text(json.dumps([rec("GetObject", t="2026-12-02T09:00:00Z")]))
    (tmp_path / "notes.txt").write_text("ignore me")
    events = load_events([tmp_path])
    assert [e.name for e in events] == ["GetObject", "ListBuckets", "ListBuckets", "ListBuckets"]


def test_principal_names():
    assert principal_of({"type": "Root", "arn": "arn:aws:iam::1:root"}) == ("root", "Root")
    assert principal_of({"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"userName": "ci"}}})[0] == "role/ci"
    assert principal_of({"type": "AWSService", "arn": "arn:aws:sts::1:assumed-role/x/sess-9"})[0] == "sess-9"


def test_root_usage_and_root_login_without_mfa_are_critical():
    root = {"type": "Root", "arn": "arn:aws:iam::1:root"}
    found = run_rules([to_event(r) for r in [
        rec("ConsoleLogin", ident=root, responseElements={"ConsoleLogin": "Success"}),
        rec("CreateUser", t="2026-12-02T10:01:00Z", ident=root)]])
    assert [(f.rule, f.severity) for f in found] == [("TH002", "critical"), ("TH001", "critical")]


def test_failed_logins_below_threshold_do_not_fire():
    fails = [rec("ConsoleLogin", t=f"2026-12-02T10:0{i}:00Z", responseElements={"ConsoleLogin": "Failure"})
             for i in range(4)]
    assert rules_of(fails) == []
    assert rules_of(fails, {"failed_login_threshold": 3}) == ["TH003"]


def test_failed_logins_spread_out_do_not_fire():
    fails = [rec("ConsoleLogin", t=f"2026-12-02T1{i}:00:00Z", responseElements={"ConsoleLogin": "Failure"})
             for i in range(6)]
    assert rules_of(fails) == []


def test_policy_parsing_admin_and_public():
    star = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    narrow = {"Statement": {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}}
    assert grants_everything(star) and not grants_everything(narrow)
    assert allows_anyone({"Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}}]})
    assert not allows_anyone({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"}}]})
    assert not allows_anyone({"Statement": [{"Effect": "Deny", "Principal": "*"}]})


def test_inline_star_policy_is_critical_but_narrow_one_is_medium():
    put = lambda doc, t: rec("PutUserPolicy", t=t, requestParameters={"userName": "bob", "policyDocument": json.dumps(doc)})
    found = run_rules([to_event(put({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, "2026-12-02T10:00:00Z")),
                       to_event(put({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}, "2026-12-02T10:05:00Z"))])
    assert [f.severity for f in found] == ["critical", "medium"]


def test_failed_calls_and_private_changes_are_ignored():
    records = [
        rec("StopLogging", errorCode="AccessDenied"),
        rec("AuthorizeSecurityGroupIngress", requestParameters={"groupId": "sg-1", "cidrIp": "10.0.0.0/8"}),
        rec("PutBucketPolicy", requestParameters={"bucketName": "b", "bucketPolicy": json.dumps(
            {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:role/app"}}]})}),
    ]
    assert rules_of(records) == []


def test_unusual_region_once_per_principal_and_configurable():
    records = [rec("RunInstances", t=f"2026-12-02T10:0{i}:00Z", region="eu-west-1") for i in range(3)]
    assert rules_of(records) == ["TH007"]
    assert rules_of(records, {"allowed_regions": ["eu-west-1"]}) == []


def test_incidents_chain_by_principal_and_gap(examples):
    found = run_rules(load_events([examples / "incident.json"]))
    incidents = group_incidents(found)
    assert {i.principal for i in incidents} == {"dev-ravi", "backup-svc"}
    assert all(i.severity == "critical" for i in incidents)
    assert len(group_incidents(found, gap_minutes=1)) > len(incidents)
    assert "## dev-ravi" in to_markdown(found, 10)


def test_cli_exit_codes_and_json(examples, tmp_path, capsys):
    assert cli(["scan", str(examples / "baseline.json")]) == 0
    assert cli(["scan", str(examples / "incident.json"), "--fail-on", "never"]) == 0
    capsys.readouterr()
    out = tmp_path / "r.json"
    assert cli(["scan", str(examples / "incident.json"), "--format", "json", "-o", str(out)]) == 1
    data = json.loads(out.read_text())
    assert data["summary"]["critical"] == 2 and len(data["incidents"]) == 2
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"allowed_regions": ["ap-south-1", "us-east-1", "ap-southeast-3"]}))
    cli(["scan", str(examples / "incident.json"), "--config", str(cfg), "--format", "json", "-o", str(out)])
    assert "TH007" not in {f["rule"] for f in json.loads(out.read_text())["findings"]}
