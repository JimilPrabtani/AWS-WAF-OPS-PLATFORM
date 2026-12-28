# WAF Ops Platform audit

Reviewed the Terraform bootstrap, four environment roots, five reusable
modules, GitHub workflows, Conftest policies, Python CLI and catalogs,
Lambda handler, detections, diagrams and operating guides. The separate
Wandor frontend and live AWS account were outside the local review.

## What changed

| Finding | Change |
|---|---|
| State bucket placeholders required edits in five places. | Backend initialization now takes the bucket at runtime. The optional API reads data state via the same configured bucket. |
| Pull request code could assume a role with write and delete permissions over the state bucket. | Main-only plan trust and dev/prod lock-only mutations. PRs run offline checks. |
| A failed case could produce a green evidence command. | Reports preserve failures and return a nonzero status. A bare managed-rule 403 requires a matching WAF log. |
| The origin check could pass when the site itself was broken. | Verify the public copy of index.html first, then require direct S3 denial. |
| The catalog expected blocks from signatures in COUNT. | The baseline expects the Log4j header case to block. The other ten cases document expected passage through WAF. These expectations need live confirmation. |
| Logging redaction left request samples exposed. | Sampling is disabled and the log redaction settings remain enabled. |
| The static site's distribution-wide 404 mapping could hide API errors. | A viewer-request function rewrites SPA routes on the static behavior only. |
| CloudFront graphs used a regional dimension. | CloudFront omits Region and uses us-east-1 for queries. The dashboard displays per-rule count metrics. |
| The drift job only ran on pushes and ignored CloudFront failures. | Daily inventory runs alongside push checks and surfaces AWS errors. |
| Runbooks described an absent TTL worker. | Terraform manages the IPv4 block list. Removal is a manual, reviewed change. |

## Priorities before a portfolio release

1. **Prove the origin boundary.** Capture a redacted dev report and a prod
   report from the same commit. Show a successful CloudFront response, the
   direct S3 denial and a WAF log confirming the managed block. Confirm the
   SNS subscription, trigger a controlled alarm and record the receipt time.
   Include a cleanup inventory and actual costs. Remove addresses, account
   IDs, request headers and identifiers before publishing evidence.
2. **Test the real API separately.** The bundled prod demo has no API.
   With Wandor deployed, verify an unauthenticated request, a valid JWT
   sent directly to the API, a valid request through CloudFront and isolation
   between two test users. Confirm a missing trip or route preserves its
   error status. Check AI provider availability and failure behavior.
3. **Finish rule tuning.** The [tuning report](RULE-TUNING-REPORT.md) is
   empty. Record per-signature hits for legitimate and synthetic requests.
   Measure false positives, note the managed rule version and repeat after
   each override. Group-level COUNT can stop evaluation inside the group
   at the first terminating match. Use per-rule overrides for deeper tuning.
4. **Reduce the IAM blast radius.** The plan role still uses AWS ReadOnlyAccess.
   Apply and local roles share broad service permissions. Separate dev, prod
   and account administration. Restrict access to state, distribution
   configuration and Lambda environment variables. The origin secret and
   optional Google client secret can appear in state. Review the actual
   GitHub environment rules and confirm the OIDC subjects.
5. **Make configuration reproducible.** CI currently plans and applies
   the bundled demo. The apply job rejects plans touching the Wandor API.
   Use distinct state keys or a dedicated
   build and deployment pipeline before mixing those workflows. Import
   existing account-level resources before enabling the security root.
6. **Validate detections and cleanup.** The scanner alarm counts all blocks
   across clients. The YAML queries are manual. Test distinct-path detection
   with a known dataset and document thresholds. Check Firehose delivery
   before teardown, including the last buffered batch. The inventory job
   checks selected resources and assumes dev in us-east-1.
7. **Test failures and concurrency.** Add mocked API tests for malformed
   inputs, provider timeouts and failed DynamoDB writes. The counter can
   consume a slot if a write fails after generation. Add idempotency and
   reconciliation for interrupted requests. Test the Rego policies against
   first-create, update and destroy plans, including unknown attributes.
   Verify deployment role permissions in a sandbox account.

## Verification scope

Local checks cover Terraform validation, mocked WAF contracts, Python tests,
Ruff, Lambda syntax and Terraform formatting. No AWS apply, live HTTP probes,
GitHub workflow runs, TFLint or Conftest execution took place during this
audit. The project remains an infrastructure lab pending those checks.

References include [AWS WAF logging](https://docs.aws.amazon.com/waf/latest/developerguide/logging-management-configure.html),
[WAF metrics](https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html),
[managed rule groups](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html),
[rule overrides](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-rule-group-override-options.html)
and [Terraform S3 state](https://developer.hashicorp.com/terraform/language/backend/s3).
