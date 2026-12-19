# trailhunt incident report

167 CloudTrail events scanned. 9 findings: 2 critical, 5 high, 2 medium, 0 low.

| Principal | Severity | Score | Window (UTC) | Findings |
|---|---|---|---|---|
| dev-ravi | critical | 39 | 12-02 22:05 to 22:17 | 5 |
| backup-svc | critical | 32 | 12-02 22:20 to 22:23 | 4 |

## dev-ravi (score 39, critical)

- `22:05:00` **high** TH003 Burst of failed console logins: 5 failures from 198.51.100.66 within 10 min
- `22:11:00` **high** TH002 Console login without MFA: from 198.51.100.66
- `22:11:10` **medium** TH008 Burst of access-denied calls (possible recon): 10 denied calls: DescribeDBInstances, DescribeTrails, GetAccountAuthorizationDetails, GetBucketPolicy, GetSecretValue
- `22:15:00` **high** TH004 Access key created for another user: dev-ravi created a key for backup-svc
- `22:17:00` **critical** TH005 Admin-level permissions granted: AttachUserPolicy on backup-svc

## backup-svc (score 32, critical)

- `22:20:00` **critical** TH006 CloudTrail logging stopped: in ap-south-1
- `22:21:00` **medium** TH007 Activity in a region you don't use: RunInstances in ap-southeast-3
- `22:21:30` **high** TH009 Security group opened to the internet: group sg-0abc1234
- `22:23:00` **high** TH010 S3 bucket policy allows everyone: customer-exports
