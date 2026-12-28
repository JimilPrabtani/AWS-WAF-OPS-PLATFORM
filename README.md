# WAF Ops Platform

Terraform deploys the same AWS WAF module on a regional Application Load
Balancer and a CloudFront distribution. The project tests whether WAF blocks
expected requests and whether the private S3 origin rejects direct access.

**Verification status** — Offline checks pass. Live AWS deployment, alert
delivery and rule tuning still need evidence. See the [project audit](docs/AUDIT.md).

## Why this exists

This project began as an audit of an existing Python/boto3 WAF prototype
([WAF-Ops-Suite](https://github.com/Akash-Bhavsar/WAF-Ops-Suite), MIT). The audit
found a defect that invalidated the prototype's central claim, plus several
smaller ones. This is the rebuild.

**The finding: the WAF could be bypassed completely.** The deployment script
disabled all four S3 Block Public Access settings, attached a bucket policy
granting `s3:GetObject` to `Principal: "*"`, enabled S3 static website hosting,
and pointed CloudFront at the origin with an empty `OriginAccessIdentity`. The
bucket was therefore readable at its own S3 URL — anyone who found it served the
same site with zero WAF rules in front of it.

Full write-up: [`docs/FINDINGS-FROM-V1.md`](docs/FINDINGS-FROM-V1.md).

| | Prototype | This |
|---|---|---|
| Origin | Public bucket, no OAC/OAI | Private bucket, OAC, `aws:SourceArn` pinned to the distribution |
| Trusted IPs | Terminating `Allow` at priority 0 — disabled every later rule | `NotStatement` scope-down inside individual rules |
| CSRF | Blocked requests missing a header WAF never validated | Origin header validation, with the limits documented |
| Request logging | None. Detection ran on sampled data | CloudWatch Logs, redacted headers, versioned detections |
| Alarms | `ActionsEnabled = false`, no topic | SNS topics with optional confirmed email |
| State | Gitignored local JSON | S3 backend, versioned, native locking |
| Credentials | `aws configure`, `AdministratorAccess` | Local assumed role and GitHub OIDC; protect Terraform state |
| Tests | 3 live suites; transport errors counted as passes | Offline unit tests, module contract tests, plan policies, live E2E |
| Failure handling | Scripts exited 0 on failure | `terraform` exit codes; CI gates |

---

## Architecture

![WAF Ops Platform architecture showing the dev ALB, production CloudFront and private S3 origin, optional Wandor API, and monitoring](docs/diagrams/WAF-OPS-diagram.png)

[Editable Eraser source](docs/diagrams/waf-ops.eraser) · [Diagram notes](docs/diagrams/README.md)

**Dev** uses a regional Web ACL and an ALB fixed response for quick rule
iterations. **Prod** uses CloudFront and a private S3 REST origin. An OAC
signs origin requests, and the bucket policy restricts reads to this distribution.

The bundled demo runs independently. Setting `content_dir` to a built Wandor
frontend also provisions the HTTP API. API Gateway checks Cognito JWTs and
Lambda checks a CloudFront-injected origin header. Persistent application data
and account monitoring use separate Terraform roots.

## Coverage

Modes are stated honestly. Three prod rules run in COUNT mode. Their matches are observations, and later rules can still block the request.

| Pri | Rule | dev | prod | Notes |
|----:|------|-----|------|-------|
| 10 | BlockedIPs | BLOCK | BLOCK | Managed through `blocked_ip_cidrs` (IPv4) |
| 20 | RateLimit | COUNT | **BLOCK** | prod: 300 req / 5 min, scoped to `/api/`, `/login`, `/search` |
| 30 | AWSCommonRuleSet | COUNT | COUNT | *Not yet promoted — awaiting tuning data* |
| 40 | AWSKnownBadInputs | BLOCK | **BLOCK** | Known bad inputs including Log4j signatures |
| 50 | AWSAnonymousIpList | COUNT | COUNT | Permanently counted — blocking every VPN user is a real cost |
| 60 | GeoRestriction | COUNT | **BLOCK** | Noise reduction, *not* a security boundary. Any VPN defeats it |
| 70 | OriginValidation | COUNT | **BLOCK** | Replaces the prototype's CSRF rule |
| 80 | SuspiciousUserAgents | COUNT | COUNT | Permanently counted — one `curl -A` flag defeats it |

The [threat model](docs/THREAT-MODEL.md) covers the limits of origin checks,
rate limiting and managed signatures. The [tuning report](docs/RULE-TUNING-REPORT.md)
documents how to collect a baseline before promoting rules.

## Quick start

Use Terraform 1.11+, Python 3.11+, Node.js and AWS CLI. These Bash commands
run from the repository root. Dev requires a default VPC with public
subnets in two availability zones. Review the [cost model](docs/COST-MODEL.md).

### Offline checks

```bash
python -m pip install -e "./wafops[dev]"
python -m pytest wafops/tests
python -m ruff check wafops
node --check modules/api/src/handler.mjs
terraform fmt -check -recursive
terraform -chdir=modules/waf init -backend=false
terraform -chdir=modules/waf test
```

### Bootstrap and deploy the dev lab

Follow the [bootstrap guide](bootstrap/README.md) once to create the state
bucket and roles. Protect the local bootstrap state. Use the same bucket for
all roots. For existing deployments, check the bucket and key before
reconfiguring the backend.

```bash
export AWS_PROFILE=wafops-deploy
export AWS_STATE_BUCKET="$(terraform -chdir=bootstrap output -raw state_bucket)"
export TF_VAR_state_bucket="$AWS_STATE_BUCKET"
terraform -chdir=envs/dev init -backend-config="bucket=$AWS_STATE_BUCKET"
terraform -chdir=envs/dev plan
terraform -chdir=envs/dev apply
wafops report generate --env dev --out reports/dev.json
terraform -chdir=envs/dev destroy
```

Allow time for WAF propagation before running the report. The report exits
nonzero on failed cases and writes the results for inspection. Managed-rule
403 responses require a correlated WAF log entry. Run teardown even after a
failed report. Use the [runbooks](docs/RUNBOOKS.md) to investigate alerts.

### CloudFront demo

```bash
terraform -chdir=envs/prod init -backend-config="bucket=$AWS_STATE_BUCKET"
terraform -chdir=envs/prod plan
terraform -chdir=envs/prod apply
wafops report generate --env prod --out reports/prod.json
wafops verify bypass --env prod
terraform -chdir=envs/prod destroy
```

The origin check requires HTTP 200 for `index.html` via CloudFront and 403
for the same object via S3. Set `alarm_email` and confirm the SNS subscription
to test alert delivery. Narrow `allowed_origins` to the deployed hostname.

### Optional Wandor application and account monitoring

The frontend lives in a separate sibling checkout. Apply `envs/data` first,
using the same backend initialization as dev. Use its outputs to configure
the frontend and build `../wandor/dist`. Populate the AI keys in Secrets
Manager outside Terraform. Set `content_dir = "../../../wandor/dist"` in
`envs/prod/terraform.tfvars` before planning prod. Update Cognito callback
and logout URLs in the data root after each new distribution and reapply data.
For Google sign-in, update the OAuth client as well.

The optional `envs/security` root enables account-wide monitoring and a budget.
Set an alert email and confirm the subscription. For persistent log delivery,
pass its `central_log_firehose_arn` output to prod. Both persistent roots
survive dev and prod teardown.

### GitHub Actions

Configure `AWS_STATE_BUCKET`, `AWS_PLAN_ROLE`, `AWS_APPLY_ROLE` and the
protected GitHub environments as described in the [bootstrap guide](bootstrap/README.md).
AWS jobs skip when their required repository variables are absent.
Pull requests run offline checks. Main runs AWS plans for the bundled demo.
Manual apply and weekly dev E2E use environment approval settings. E2E checks
for occupied dev state before deploying. Daily inventory checks look for
remaining ACLs, load balancers and distributions.

## Cost

WAF and ALB charges depend on runtime and traffic. The persistent data and
security roots can continue to incur charges after cleanup. See the
[cost model](docs/COST-MODEL.md) for estimates and exclusions.

## Repository map

| Path | What's in it |
|---|---|
| `bootstrap/` | State bucket, GitHub OIDC provider, plan/apply/human roles, deploy policies, wandor's site-deploy role. Run once |
| `modules/waf/` | The core module. Dual scope, rules as typed data, logging, IP sets |
| `modules/static-site/` | Private S3 + CloudFront + OAC serving any build directory, SPA fallback, optional /api origin. The bypass fix lives here |
| `modules/api/` | wandor's backend: Lambda + HTTP API, Cognito JWT auth, AI failover, free-plan cap, OWASP-LLM hardening |
| `modules/alb-target/` | Fixed-response ALB. The fast dev target |
| `modules/observability/` | Dashboard, SNS, alarms (WAF + API), detection metric filters |
| `envs/dev`, `envs/prod` | Thin roots. Same rules, different modes — `diff` them |
| `envs/data` | PERSISTENT app layer: Cognito, DynamoDB, AI-keys secret, RUM. Never in the destroy cycle |
| `envs/security` | Always-on account baseline: CloudTrail, Config, Security Hub CSPM, GuardDuty, Access Analyzer, budget alert |
| `../wandor` | The protected application (React SPA + its deploy workflow) |
| `policies/conftest/` | Custom OPA policies encoding this project's own defects |
| `detections/` | Detection-as-code: query, threshold, rationale, false positives |
| `wafops/` | Python CLI: attack suite, benign suite, bypass check, evidence bundle |
| `docs/` | Code walkthrough, threat model, tuning report, runbooks, cost model, findings from the v1 audit |

Start with [`docs/CODE-WALKTHROUGH.md`](docs/CODE-WALKTHROUGH.md).

---

## Credits

Started from a Python/boto3 prototype by
[Akash Bhavsar](https://github.com/Akash-Bhavsar/WAF-Ops-Suite), MIT licensed.
The attack payload catalog and the false-positive testing approach are derived
from that project; the infrastructure, security model and tooling are a rewrite.

## License

MIT — see [LICENSE](LICENSE).
