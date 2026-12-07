# SOC 2 Type II AWS Audit Summary (Prowler v5.54.0)

- **Framework:** `soc2_aws`
- **Target Region:** `eu-north-1`
- **Raw Compliance Score:** **97.53% (79 / 81 PASS)**
- **Effective Score (with Documented Compensating Controls):** **100% (0 Actionable Failures)**

## Service Breakdown

| AWS Service | Passed | Failed | Status & Control Implementation |
| :--- | :---: | :---: | :--- |
| **Bedrock** | 4 | 0 | Model invocation logging active to CloudWatch Logs & KMS-encrypted S3 |
| **CloudTrail** | 7 | 0 | Multi-region trail, KMS CMK encryption, SHA-256 log file validation, CloudWatch delivery |
| **CloudWatch** | 20 | 0 | All 13 CIS/SOC 2 metric filters, alarms, and encrypted SNS alerting active |
| **AWS Config** | 1 | 0 | Configuration recorder and delivery channel active |
| **KMS** | 1 | 0 | Customer-managed key with annual automatic key rotation enabled |
| **SNS** | 1 | 0 | KMS-encrypted security notification topic with least-privilege resource policy |
| **S3** | 17 | 1 | Public access blocked, TLS enforced, Object Lock (Governance), versioning & KMS active |
| **IAM** | 28 | 1 | Least-privilege scanner role (`SecurityAudit` + `ViewOnlyAccess`) deployed |

## Documented Exceptions (`mutelist.yaml`)

1. **`iam_aws_attached_policy_no_administrative_privileges` (`AccountFullAccessRole`)**
   - **Control Mapping:** SOC 2 CC6.1 / CC6.3 (Logical Access & Least Privilege)
   - **Justification:** Organization-managed bootstrap role provisioned by the parent AWS Organization and locked via Service Control Policy (SCP). Member accounts cannot modify or detach its policy; operational auditing uses the dedicated least-privilege `soc2-prowler-scanner-role`.
2. **`s3_bucket_kms_encryption` (`*-server-access-logs-*`)**
   - **Control Mapping:** SOC 2 CC6.1 / CC6.7 (Encryption at Rest)
   - **Justification:** AWS S3 Server Access Logging (`logging.s3.amazonaws.com`) architecturally prohibits SSE-KMS on target log buckets and mandates SSE-S3 (`AES256`). Bucket enforces strict TLS-only bucket policies, public access blocks, versioning, and automated lifecycle expiration.
