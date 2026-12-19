"""Write two synthetic CloudTrail files: a quiet baseline day and a day with an attack story.

All accounts, IPs and names are made up. Run: python examples/make_examples.py
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACCOUNT = "111122223333"
OFFICE_IP = "203.0.113.10"
ATTACKER_IP = "198.51.100.66"


def user(name):
    return {"type": "IAMUser", "userName": name, "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "accountId": ACCOUNT}


def role(name):
    return {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{name}/session",
            "sessionContext": {"sessionIssuer": {"type": "Role", "userName": name}}}


def rec(t, ident, source, name, region="ap-south-1", ip=OFFICE_IP, **extra):
    r = {"eventVersion": "1.08", "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "userIdentity": ident,
         "eventSource": source, "eventName": name, "awsRegion": region, "sourceIPAddress": ip,
         "userAgent": "aws-cli/2.15.0"}
    r.update(extra)
    return r


def baseline(day: datetime, rng: random.Random) -> list[dict]:
    out = []
    reads = [("ec2.amazonaws.com", "DescribeInstances"), ("s3.amazonaws.com", "ListBuckets"),
             ("s3.amazonaws.com", "GetObject"), ("lambda.amazonaws.com", "ListFunctions"),
             ("logs.amazonaws.com", "FilterLogEvents")]
    for name in ("asha", "dev-ravi"):
        t = day + timedelta(hours=9, minutes=rng.randint(0, 20))
        out.append(rec(t, user(name), "signin.amazonaws.com", "ConsoleLogin", region="us-east-1",
                       responseElements={"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "Yes"}))
        for _ in range(40):
            t += timedelta(minutes=rng.randint(1, 9))
            src, ev = rng.choice(reads)
            out.append(rec(t, user(name), src, ev))
    t = day + timedelta(hours=2)
    for _ in range(60):
        t += timedelta(minutes=rng.randint(5, 25))
        out.append(rec(t, role("etl-runner"), "s3.amazonaws.com", rng.choice(["PutObject", "GetObject"]),
                       ip="lambda.amazonaws.com", userAgent="Boto3/1.34"))
    return out


def attack(day: datetime) -> list[dict]:
    t = day + timedelta(hours=22, minutes=5)
    out = []
    for i in range(7):  # password spraying against the console
        out.append(rec(t + timedelta(seconds=40 * i), user("dev-ravi"), "signin.amazonaws.com", "ConsoleLogin",
                       region="us-east-1", ip=ATTACKER_IP, errorMessage="Failed authentication",
                       responseElements={"ConsoleLogin": "Failure"}, additionalEventData={"MFAUsed": "No"}))
    t += timedelta(minutes=6)
    out.append(rec(t, user("dev-ravi"), "signin.amazonaws.com", "ConsoleLogin", region="us-east-1", ip=ATTACKER_IP,
                   responseElements={"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "No"}))
    for i, ev in enumerate(["ListUsers", "ListRoles", "GetAccountAuthorizationDetails", "ListAccessKeys",
                            "DescribeTrails", "ListBuckets", "GetBucketPolicy", "ListSecrets", "GetSecretValue",
                            "DescribeDBInstances", "ListKeys"]):
        out.append(rec(t + timedelta(seconds=10 * (i + 1)), user("dev-ravi"), "iam.amazonaws.com", ev,
                       ip=ATTACKER_IP, errorCode="AccessDenied", errorMessage="not authorized"))
    t += timedelta(minutes=4)
    out.append(rec(t, user("dev-ravi"), "iam.amazonaws.com", "CreateAccessKey", ip=ATTACKER_IP,
                   requestParameters={"userName": "backup-svc"}))
    t += timedelta(minutes=2)
    out.append(rec(t, user("dev-ravi"), "iam.amazonaws.com", "AttachUserPolicy", ip=ATTACKER_IP,
                   requestParameters={"userName": "backup-svc",
                                      "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    t += timedelta(minutes=3)
    out.append(rec(t, user("backup-svc"), "cloudtrail.amazonaws.com", "StopLogging", ip=ATTACKER_IP,
                   requestParameters={"name": "org-trail"}))
    t += timedelta(minutes=1)
    out.append(rec(t, user("backup-svc"), "ec2.amazonaws.com", "RunInstances", region="ap-southeast-3",
                   ip=ATTACKER_IP, requestParameters={"instanceType": "p4d.24xlarge"}))
    out.append(rec(t + timedelta(seconds=30), user("backup-svc"), "ec2.amazonaws.com",
                   "AuthorizeSecurityGroupIngress", region="ap-southeast-3", ip=ATTACKER_IP,
                   requestParameters={"groupId": "sg-0abc1234", "ipPermissions": {"items": [
                       {"fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}))
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                                      "Resource": "arn:aws:s3:::customer-exports/*"}]}
    out.append(rec(t + timedelta(minutes=2), user("backup-svc"), "s3.amazonaws.com", "PutBucketPolicy",
                   ip=ATTACKER_IP, requestParameters={"bucketName": "customer-exports",
                                                      "bucketPolicy": json.dumps(policy)}))
    return out


def main(dest: str | Path = Path(__file__).parent) -> None:
    dest = Path(dest)
    rng = random.Random(7)
    day1 = datetime(2026, 12, 1, tzinfo=timezone.utc)
    day2 = day1 + timedelta(days=1)
    (dest / "baseline.json").write_text(json.dumps({"Records": baseline(day1, rng)}, indent=1))
    (dest / "incident.json").write_text(json.dumps({"Records": baseline(day2, rng) + attack(day2)}, indent=1))


if __name__ == "__main__":
    main()
