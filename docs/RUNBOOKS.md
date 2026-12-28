# Runbooks

Three scenarios. Each is written to be followed at 2am by someone who did not
build this.

---

## 1. A legitimate user is being blocked

**Symptom:** a report that the site returns 403 with
`{"error": "blocked"}`, or the `wafops-*-waf-allowed-collapse` alarm fires.

**Triage**

1. Get the user's public address and an approximate time.
2. Find the terminating rule:

   ```
   fields @timestamp, httpRequest.clientIp as ip, terminatingRuleId as rule, httpRequest.uri
   | filter ip = "203.0.113.9"
   | filter action = "BLOCK"
   | sort @timestamp desc
   | limit 20
   ```

**Contain** — pick the narrowest option that works:

- *One user, urgent:* add them to `trusted_ip_cidrs` in `envs/prod/terraform.tfvars`
  and apply. Note this only exempts them from rules with `exempt_trusted_ips`,
  which is the intended blast radius.
- *One managed sub-rule, many users:* add a `rule_action_overrides` entry setting
  that sub-rule to `COUNT`, and apply.
- *A whole rule is wrong:* change its `mode` to `COUNT` in `envs/prod/rules.tf`
  and apply. One-line change, one-line revert.

**Recover.** Record the case in `docs/RULE-TUNING-REPORT.md` and add the request
shape to `wafops/src/wafops/payloads/benign.yaml` so it is a permanent regression
test. A false positive that does not become a test case will recur.

---

## 2. Scanner sweep

**Symptom:** the `scanner_sweep` detection alarm fires.

**Triage**

```
fields @timestamp, httpRequest.clientIp as ip, httpRequest.uri as uri
| filter action = "BLOCK"
| stats count_distinct(uri) as paths, count(*) as hits by ip
| sort paths desc
| limit 20
```

**Decide.** A single source with many distinct paths is a scanner. Many sources
each with few paths is *not* — that is a distributed pattern, and blocking it by
address will hit real users.

**Contain (single source only)**

Review ownership and impact. Add the confirmed IPv4 CIDR to
`blocked_ip_cidrs` in the target root, preserving any existing entries.
Record the reason and expiry in the incident ticket, review the plan and
apply it. Schedule removal and verify the next plan removes only that entry.
The platform has no automatic expiry worker.

**Recover.** Confirm nothing succeeded — check `AllowedRequests` from that source
for 2xx responses to unusual paths.

---

## 3. Origin bypass suspected

**Symptom:** the prod `origin-bypass` assertion fails, or the origin bucket shows
traffic that did not come through CloudFront.

This is the failure mode this project exists to prevent. Treat it as an incident.

**Triage**

```bash
terraform -chdir=envs/prod output origin_bypass_url
curl -sS -o /dev/null -w '%{http_code}\n' "$(terraform -chdir=envs/prod output -raw origin_bypass_url)"
```

A direct 200 serving the site confirms exposure. Investigate timeouts, redirects and other errors separately.

**Contain immediately**

```bash
aws s3api put-public-access-block --bucket <bucket> \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Then find out how it happened.** Terraform should have prevented it, so either
someone changed it out of band (check CloudTrail for `PutBucketPolicy` and
`PutPublicAccessBlock`) or a policy gap let it through. If the latter, the fix is
a new case in `policies/conftest/no_public_buckets.rego`, not just a re-apply.

**Recover.** `terraform apply` to restore declared state, then re-run
`wafops verify bypass` to confirm.
