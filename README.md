# AWS SOC 2 Compliance Lab (Terraform + Prowler + Shift-Left CI/CD)

Infrastructure-as-Code (IaC) reference architecture and automated compliance pipeline achieving **97.53% (79/81)** raw pass rate—and **100% effective compliance** with documented compensating controls—against the **SOC 2 AWS** framework (`soc2_aws`).

## Architecture Overview

All infrastructure is provisioned declaratively in `main.tf` and audited with **Prowler v5.54.0**:

- **Encryption & Key Management (CC6.1, CC6.7):** Customer-managed AWS KMS key with automatic annual key rotation encrypting CloudTrail logs, S3 buckets, CloudWatch Log Groups, and SNS topics.
- **Immutable Audit Logging (CC7.2, A1.2):** Multi-region AWS CloudTrail with log file integrity validation, delivering events to CloudWatch Logs and an S3 bucket protected by **S3 Object Lock (Governance mode)** and versioning.
- **Threat Detection & Alerting (CC7.2, CC7.3):** 13 CIS/SOC 2 CloudWatch metric filters and alarms (monitoring root usage, IAM policy changes, unauthorized API calls, S3 policy changes, VPC/NACL/Security Group modifications, and Organizations events) routed to an encrypted SNS topic.
- **Configuration Drift & AI Governance (CC7.1, CC8.1):** AWS Config continuous recording plus Amazon Bedrock model invocation logging to CloudWatch and S3.
- **Least-Privilege Auditing (CC6.3):** Dedicated read-only `soc2-prowler-scanner-role` (`SecurityAudit` + `ViewOnlyAccess`) for compliance scanning.

## SOC 2 Trust Services Criteria Coverage

| Criteria | Domain | Implemented Controls |
| :--- | :--- | :--- |
| **CC6.1 / CC6.6** | Logical & Network Access | S3 Block Public Access, SSL/TLS-only bucket policies, least-privilege IAM roles |
| **CC6.3** | Role-Based Access | Scoped scanner IAM role separating audit execution from administrative duties |
| **CC6.7** | Data Transmission & Storage | KMS CMK encryption at rest across S3, CloudTrail, CloudWatch, and SNS |
| **CC7.1 / CC8.1** | Configuration & Change Management | AWS Config recorder, S3 versioning, IaC-managed drift prevention |
| **CC7.2 / CC7.3** | Anomaly Detection & Monitoring | Multi-region CloudTrail + 13 real-time CloudWatch metric alarms + SNS notifications |
| **A1.2** | Availability & Log Retention | S3 Object Lock (Governance retention) and automated lifecycle policies |

## Architectural Exceptions & Compensating Controls

Rather than bypassing security rules or breaking AWS service integrations to artificially force a 100% raw scanner output, two platform-enforced findings are formally documented in [`mutelist.yaml`](mutelist.yaml):

1. **SCP-Locked Organization Role (`iam_aws_attached_policy_no_administrative_privileges`):** `AccountFullAccessRole` is controlled by the parent AWS Organization via a Service Control Policy (SCP) and cannot be modified at the member-account level. Compensating control: dedicated `soc2-prowler-scanner-role` for all compliance scans.
2. **S3 Access Log Target Encryption (`s3_bucket_kms_encryption`):** AWS S3 Server Access Logging (`logging.s3.amazonaws.com`) only supports SSE-S3 (`AES256`) on destination log buckets—enabling SSE-KMS breaks log delivery across all source buckets. Compensating control: strict HTTPS-only bucket policies, public access blocks, and lifecycle management.

Full audit metrics are available in [`docs/COMPLIANCE_SUMMARY.md`](docs/COMPLIANCE_SUMMARY.md).

## Shift-Left & Continuous Compliance Pipeline

The repository includes a GitHub Actions workflow (`.github/workflows/soc2-compliance.yml`):

1. **Static IaC Security Scan (Shift-Left):** Runs **Checkov** on every push and pull request to block misconfigured Terraform resources before deployment.
2. **Continuous Runtime Audit:** Authenticates to AWS via OIDC, runs **Prowler (`soc2_aws`)** with `mutelist.yaml`, uploads HTML/OCSF/CSV reports as workflow artifacts, and archives versioned audit evidence to an S3 compliance bucket.

## Quick Start

```bash
# 1. Validate and deploy infrastructure
terraform init
terraform plan
terraform apply

# 2. Run SOC 2 compliance audit with documented exceptions
prowler aws --compliance soc2_aws -f eu-north-1 -w mutelist.yaml

# 3. Tear down lab resources
terraform destroy