# Cost model

Illustrative us-east-1 rates for the lab. Check current pricing and your account
usage before deployment.

## Rates

| Component | Rate | Source |
|---|---|---|
| WAF Web ACL | $5.00 / month, **prorated hourly** | [AWS WAF pricing](https://aws.amazon.com/waf/pricing) |
| WAF rule | $1.00 / month each, prorated hourly | same |
| WAF managed rule group | $1.00 / month each, prorated hourly | same |
| WAF requests | $0.60 per million | same |
| ALB | $0.0225 / hour + $0.008 / LCU-hour | [ELB pricing](https://aws.amazon.com/elasticloadbalancing/pricing/) |
| CloudFront | Within the perpetual free tier at this volume | — |
| CloudWatch Logs | Ingest + short retention | pennies per run |
| S3 (state + origin) | A few MB | ~$0.01 / month |

Hourly proration is the fact that makes this whole posture work. A Web ACL you
run for two hours costs two hours, not a month.

## Derived figures

**dev, while running**

```
ALB                        $0.02250 / hr
LCU (test volume)        ~ $0.00100 / hr
Web ACL   $5 / 730 hr      $0.00685 / hr
8 rules   $8 / 730 hr      $0.01096 / hr
                          ─────────────
                          ~$0.0413 / hr
```

An eight-hour working session: **about $0.33**.
These estimates exclude public IPv4 charges, additional log ingestion, alarms, dashboard usage and account-wide services.

**prod, while running**

```
Web ACL   $5 / 730 hr      $0.00685 / hr
8 rules   $8 / 730 hr      $0.01096 / hr
CloudFront                 $0 (free tier)
S3                       ~ $0
                          ─────────────
                          ~$0.0178 / hr
```

Plus roughly 40 minutes of unavoidable CloudFront deploy and teardown time per
cycle. A three-hour validation window: **about $0.06**.

**After teardown** the S3 state bucket retains versions. The data root
keeps a Secrets Manager secret, Cognito, RUM and DynamoDB. The security root
keeps CloudTrail, Config, Security Hub, GuardDuty, Firehose and S3 storage.
Check the [AWS pricing calculator](https://calculator.aws/) for the selected
services and [public IPv4 charges](https://aws.amazon.com/vpc/pricing/).
The budget sends notifications when configured.

## Inventory checks

The daily workflow checks project-named Web ACLs, ALBs and distributions.
Review the remaining roots and billing separately.

## WAF capacity units

Run `terraform output web_acl_capacity` after an apply. WCU is a separate budget
from cost — 1500 by default per Web ACL — and it is what limits how many rules
you can run, not money. Two notes on this configuration:

- The `never_matches` exemption pattern (see the code walkthrough) costs about
  1 WCU per rule. Cheap for the readability it buys.
- Managed rule groups have fixed published capacities; `AWSManagedRulesCommonRuleSet`
  is the largest item here by a wide margin.

## Optional services

The security root includes Firehose, GuardDuty and Security Hub. The demo
can run without this root. The project uses the default CloudFront domain.
