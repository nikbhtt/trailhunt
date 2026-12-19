# trailhunt

Hunt for suspicious activity in AWS CloudTrail logs, with rules you can explain to an auditor.

[![CI](https://github.com/nikbhtt/trailhunt/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/trailhunt/actions/workflows/ci.yml)

Small AWS accounts often have CloudTrail switched on and nobody reading it. GuardDuty costs money and its
findings are hard to explain; a SIEM is overkill. `trailhunt` reads the raw CloudTrail files you already
have (`.json`, `.jsonl`, `.json.gz`, or a whole S3 export folder), runs ten clear detection rules, and groups
the hits into incidents per identity so you can see the story, not just a pile of alerts.

No dependencies beyond the Python standard library. Runs offline.

## What it detects

| Rule | Severity | What it catches |
|---|---|---|
| TH001 | critical | Root account used for anything other than signing in |
| TH002 | high (critical for root) | Console login without MFA |
| TH003 | high | Burst of failed console logins from one IP (default 5 in 10 min) |
| TH004 | high / medium | Access key created, high when created for a different user |
| TH005 | critical / medium | IAM policy change; critical when it grants AdministratorAccess-like rights or `Action: "*"` |
| TH006 | critical | Logging tampering: StopLogging, DeleteTrail, GuardDuty detector deleted, Config stopped, flow logs deleted |
| TH007 | medium | Activity in a region you don't use (once per identity and region) |
| TH008 | medium | Burst of AccessDenied calls from one identity (recon) |
| TH009 | high | Security group ingress opened to `0.0.0.0/0` or `::/0` |
| TH010 | high | S3 bucket made public (ACL to AllUsers, policy with `Principal: "*"`, public access block removed) |

Failed calls are ignored by the change rules (a denied `StopLogging` did not stop logging). Policies are parsed,
not string-matched, so a policy that only names `*` in `Resource` is not flagged as admin.

## Quick start

```bash
pip install git+https://github.com/nikbhtt/trailhunt
python examples/make_examples.py           # writes a quiet day and a day with an attack in it
trailhunt scan examples/baseline.json      # 142 events, 0 findings, exit 0
trailhunt scan examples/incident.json      # 9 findings, exit 1
trailhunt scan ./cloudtrail-export/ --format markdown -o report.md
```

Example output on the synthetic incident day:

```
trailhunt: 167 events, 9 findings (critical 2, high 5, medium 2, low 0)

[CRITICAL] TH005 2026-12-02 22:17:00 dev-ravi: Admin-level permissions granted (AttachUserPolicy on backup-svc)
[CRITICAL] TH006 2026-12-02 22:20:00 backup-svc: CloudTrail logging stopped (in ap-south-1)
[HIGH    ] TH003 2026-12-02 22:05:00 dev-ravi: Burst of failed console logins (5 failures from 198.51.100.66 within 10 min)
[HIGH    ] TH002 2026-12-02 22:11:00 dev-ravi: Console login without MFA (from 198.51.100.66)
[HIGH    ] TH004 2026-12-02 22:15:00 dev-ravi: Access key created for another user (dev-ravi created a key for backup-svc)
[HIGH    ] TH009 2026-12-02 22:21:30 backup-svc: Security group opened to the internet (group sg-0abc1234)
[HIGH    ] TH010 2026-12-02 22:23:00 backup-svc: S3 bucket policy allows everyone (customer-exports)
[MEDIUM  ] TH008 2026-12-02 22:11:10 dev-ravi: Burst of access-denied calls (possible recon) (10 denied calls: ...)
[MEDIUM  ] TH007 2026-12-02 22:21:00 backup-svc: Activity in a region you don't use (RunInstances in ap-southeast-3)
```

The markdown format adds an incident table, scored by severity (critical 15, high 7, medium 3, low 1) and
chained per identity when findings are less than an hour apart. See
[examples/incident_report.md](examples/incident_report.md).

## Options

```
trailhunt scan PATHS... [--config cfg.json] [--format text|json|markdown] [-o FILE] [--fail-on high]
```

* `--fail-on` exits 1 if any finding is at or above that severity (`never` always exits 0), so it can gate a
  nightly job.
* `--config` overrides any default:

```json
{
  "allowed_regions": ["ap-south-1", "us-east-1"],
  "failed_login_threshold": 5,
  "failed_login_window_minutes": 10,
  "access_denied_threshold": 10,
  "access_denied_window_minutes": 5,
  "admin_policies": ["AdministratorAccess", "IAMFullAccess", "PowerUserAccess"]
}
```

## Getting the logs

```bash
aws s3 sync s3://<your-cloudtrail-bucket>/AWSLogs/<account-id>/CloudTrail/ap-south-1/2026/12/ ./ct/
trailhunt scan ./ct/
```

`trailhunt` only reads files; it never calls AWS.

## Limits

* Rules look at one batch of files at a time; there is no long-term baseline per user yet.
* Incidents are chained per identity. An attacker who pivots to a second identity (as in the example) shows up as
  two incidents; the shared source IP is visible in the JSON output.
* The examples are synthetic: account IDs and IPs come from documentation ranges.

## Development

```bash
pip install -e ".[dev]"
pytest -q        # 13 tests
```

MIT licence.
