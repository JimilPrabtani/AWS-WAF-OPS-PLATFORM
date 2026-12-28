# ---------------------------------------------------------------------------
# security: the account-level, ALWAYS-ON baseline.
#
# Drawn from the AWS Security Reference Architecture, scaled to one account:
# CloudTrail (audit log), AWS Config (required by Security Hub's checks),
# Security Hub CSPM, IAM Access Analyzer, GuardDuty, findings routed to email,
# and a hard budget alert. Deliberately NOT part of the deploy-and-destroy
# cycle: posture management that turns off with the app is not posture
# management.
#
# Cost: CloudTrail free (one mgmt trail) + Config ~$1-3/mo at this resource
# count + Security Hub a few $/mo after its 30-day trial + GuardDuty ~$1-5/mo
# after its trial. Access Analyzer, EventBridge and Budgets are free.
# ---------------------------------------------------------------------------

data "aws_caller_identity" "current" {}

# --- Notifications ---------------------------------------------------------

# Its own topic, not the observability module's: that one is destroyed with
# prod, and security findings must keep reaching someone.
resource "aws_sns_topic" "security" {
  name = "${var.name}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count = var.alarm_email == null ? 0 : 1

  topic_arn = aws_sns_topic.security.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

data "aws_iam_policy_document" "sns_events" {
  statement {
    sid     = "AllowEventBridgePublish"
    effect  = "Allow"
    actions = ["sns:Publish"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    resources = [aws_sns_topic.security.arn]
  }
}

resource "aws_sns_topic_policy" "security" {
  arn    = aws_sns_topic.security.arn
  policy = data.aws_iam_policy_document.sns_events.json
}

# --- CloudTrail ------------------------------------------------------------

resource "aws_s3_bucket" "trail" {
  bucket        = "${var.name}-trail-${data.aws_caller_identity.current.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket = aws_s3_bucket.trail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "trail_bucket" {
  statement {
    sid     = "AWSCloudTrailAclCheck"
    effect  = "Allow"
    actions = ["s3:GetBucketAcl"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    resources = [aws_s3_bucket.trail.arn]
  }

  statement {
    sid     = "AWSCloudTrailWrite"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket     = aws_s3_bucket.trail.id
  policy     = data.aws_iam_policy_document.trail_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.trail]
}

# One multi-region management-event trail: inside the CloudTrail free tier.
# Delivers to S3 (durable) AND CloudWatch Logs (queryable/alarmable) so
# control-plane audit survives in one place even when prod/dev are destroyed.
resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/${var.name}-trail"
  retention_in_days = 90
}

data "aws_iam_policy_document" "trail_logs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "trail_logs" {
  name               = "${var.name}-trail-to-cw"
  assume_role_policy = data.aws_iam_policy_document.trail_logs_assume.json
}

data "aws_iam_policy_document" "trail_logs_write" {
  statement {
    sid       = "WriteTrailLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:*"]
  }
}

resource "aws_iam_role_policy" "trail_logs" {
  name   = "write-trail-logs"
  role   = aws_iam_role.trail_logs.id
  policy = data.aws_iam_policy_document.trail_logs_write.json
}

resource "aws_cloudtrail" "main" {
  name                          = "${var.name}-trail"
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.trail_logs.arn

  # Optional S3 data-event selectors (object-level). Empty by default: data
  # events bill per 100k and are not needed for the control-plane baseline.
  # Pass bucket ARNs (e.g. the prod content bucket) to audit object reads.
  dynamic "event_selector" {
    for_each = length(var.trail_data_events_s3_arns) == 0 ? [] : [1]
    content {
      read_write_type           = "All"
      include_management_events = true

      dynamic "data_resource" {
        for_each = var.trail_data_events_s3_arns
        content {
          type   = "AWS::S3::Object"
          values = ["${data_resource.value}/"]
        }
      }
    }
  }

  depends_on = [aws_s3_bucket_policy.trail, aws_iam_role_policy.trail_logs]
}

# Tamper alarm: someone stopping or rewriting the trail is the first thing an
# attacker does. Pattern matches the CloudTrail console/API calls for it.
resource "aws_cloudwatch_log_metric_filter" "trail_tamper" {
  name           = "${var.name}-trail-tamper"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = "{ ($.eventName = DeleteTrail) || ($.eventName = UpdateTrail) || ($.eventName = StopLogging) || ($.eventName = DeleteLogStream) }"

  metric_transformation {
    name          = "TrailTamper"
    namespace     = "WAFops/Security"
    value         = "1"
    unit          = "Count"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "trail_tamper" {
  alarm_name          = "${var.name}-trail-tamper"
  alarm_description   = "CloudTrail was stopped, updated or deleted. Investigate immediately."
  namespace           = "WAFops/Security"
  metric_name         = "TrailTamper"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  actions_enabled = true
  alarm_actions   = [aws_sns_topic.security.arn]
}

# --- AWS Config (prerequisite for Security Hub CSPM checks) ----------------

resource "aws_s3_bucket" "config" {
  bucket        = "${var.name}-config-${data.aws_caller_identity.current.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "config" {
  bucket = aws_s3_bucket.config.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "config_bucket" {
  statement {
    sid     = "AWSConfigBucketPermissionsCheck"
    effect  = "Allow"
    actions = ["s3:GetBucketAcl", "s3:ListBucket"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    resources = [aws_s3_bucket.config.arn]
  }

  statement {
    sid     = "AWSConfigBucketDelivery"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    resources = ["${aws_s3_bucket.config.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "config" {
  bucket     = aws_s3_bucket.config.id
  policy     = data.aws_iam_policy_document.config_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.config]
}

# The service-linked role is AWS-managed; no hand-rolled Config role to audit.
resource "aws_iam_service_linked_role" "config" {
  aws_service_name = "config.amazonaws.com"
}

resource "aws_config_configuration_recorder" "main" {
  name     = "default"
  role_arn = aws_iam_service_linked_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "default"
  s3_bucket_name = aws_s3_bucket.config.id
  depends_on     = [aws_config_configuration_recorder.main, aws_s3_bucket_policy.config]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# --- Security Hub CSPM -----------------------------------------------------

resource "aws_securityhub_account" "main" {
  enable_default_standards = false # subscribe explicitly below
  depends_on               = [aws_config_configuration_recorder_status.main]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

# --- IAM Access Analyzer ---------------------------------------------------

# Continuously flags anything externally accessible. This is the automated,
# always-on version of `wafops verify bypass`: the public-bucket
# misconfiguration this platform was built around would appear here within
# minutes of being introduced.
resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = "${var.name}-external-access"
  type          = "ACCOUNT"
}

# --- GuardDuty -------------------------------------------------------------

resource "aws_guardduty_detector" "main" {
  enable = true
}

# --- Findings -> email -----------------------------------------------------

resource "aws_cloudwatch_event_rule" "securityhub_high" {
  name        = "${var.name}-securityhub-high"
  description = "HIGH/CRITICAL Security Hub findings"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["HIGH", "CRITICAL"] }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "securityhub_high" {
  rule = aws_cloudwatch_event_rule.securityhub_high.name
  arn  = aws_sns_topic.security.arn
}

resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${var.name}-guardduty-high"
  description = "GuardDuty findings with severity >= 7"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail      = { severity = [{ numeric = [">=", 7] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_high" {
  rule = aws_cloudwatch_event_rule.guardduty_high.name
  arn  = aws_sns_topic.security.arn
}

# --- Access Analyzer -> email (was missing: findings were generated but never
# notified, so the public-bucket class of defect stayed silent) --------------

resource "aws_cloudwatch_event_rule" "accessanalyzer_active" {
  name        = "${var.name}-accessanalyzer-active"
  description = "Access Analyzer ACTIVE findings (e.g. bucket made public)"
  event_pattern = jsonencode({
    source      = ["aws.accessanalyzer"]
    detail-type = ["Access Analyzer Finding"]
    detail      = { status = ["ACTIVE"] }
  })
}

resource "aws_cloudwatch_event_target" "accessanalyzer_active" {
  rule = aws_cloudwatch_event_rule.accessanalyzer_active.name
  arn  = aws_sns_topic.security.arn
}

# --- MEDIUM findings (HIGH-only left a blind spot) ---------------------------

resource "aws_cloudwatch_event_rule" "securityhub_medium" {
  name        = "${var.name}-securityhub-medium"
  description = "MEDIUM Security Hub findings"
  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["MEDIUM"] }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "securityhub_medium" {
  rule = aws_cloudwatch_event_rule.securityhub_medium.name
  arn  = aws_sns_topic.security.arn
}

resource "aws_cloudwatch_event_rule" "guardduty_medium" {
  name        = "${var.name}-guardduty-medium"
  description = "GuardDuty findings with severity 4.0-6.9"
  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail      = { severity = [{ numeric = [">=", 4, "<", 7] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_medium" {
  rule = aws_cloudwatch_event_rule.guardduty_medium.name
  arn  = aws_sns_topic.security.arn
}

# --- Config compliance changes -> email --------------------------------------

resource "aws_cloudwatch_event_rule" "config_noncompliant" {
  name        = "${var.name}-config-noncompliant"
  description = "Config rule turned NON_COMPLIANT"
  event_pattern = jsonencode({
    source      = ["aws.config"]
    detail-type = ["Config Rules Compliance Change"]
    detail = {
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  })
}

resource "aws_cloudwatch_event_target" "config_noncompliant" {
  rule = aws_cloudwatch_event_rule.config_noncompliant.name
  arn  = aws_sns_topic.security.arn
}

# --- Central audit archive ---------------------------------------------------
# Persistent, ~$0 S3 bucket where evidence bundles and exported app logs land
# so they survive prod/dev destroy. Versioned; lifecycle keeps costs flat.

resource "aws_s3_bucket" "audit_archive" {
  bucket        = "${var.name}-audit-archive-${data.aws_caller_identity.current.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id

  rule {
    id     = "expire-old-exports"
    status = "Enabled"
    expiration {
      days = 365
    }
  }
}

# --- Central log ingestion (Firehose -> audit archive) ------------------------
# Prod/dev are ephemeral; this stream is persistent. Prod attaches
# CloudWatch subscription filters (see modules/observability
# var.central_log_firehose_arn) pointing here so WAF + Lambda + API access
# logs land in the audit archive and survive `terraform destroy` on prod.
# Empty at rest (~$0); pay only per GB delivered during validation cycles.

data "aws_iam_policy_document" "firehose_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["firehose.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "central_logs" {
  name               = "${var.name}-central-logs-firehose"
  assume_role_policy = data.aws_iam_policy_document.firehose_assume.json
}

data "aws_iam_policy_document" "firehose_s3" {
  statement {
    sid     = "WriteArchive"
    actions = ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketLocation", "s3:ListBucket"]
    resources = [
      aws_s3_bucket.audit_archive.arn,
      "${aws_s3_bucket.audit_archive.arn}/*",
    ]
  }

  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${var.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/kinesisfirehose/${var.name}-central-logs*"]
  }
}

resource "aws_iam_role_policy" "central_logs" {
  name   = "firehose-to-archive"
  role   = aws_iam_role.central_logs.id
  policy = data.aws_iam_policy_document.firehose_s3.json
}

resource "aws_cloudwatch_log_group" "firehose" {
  name              = "/aws/kinesisfirehose/${var.name}-central-logs"
  retention_in_days = 14
}

resource "aws_cloudwatch_log_stream" "firehose" {
  name           = "S3Delivery"
  log_group_name = aws_cloudwatch_log_group.firehose.name
}

resource "aws_kinesis_firehose_delivery_stream" "central_logs" {
  depends_on  = [aws_iam_role_policy.central_logs]
  name        = "${var.name}-central-logs"
  destination = "extended_s3"

  extended_s3_configuration {
    bucket_arn         = aws_s3_bucket.audit_archive.arn
    role_arn           = aws_iam_role.central_logs.arn
    prefix             = "cw-logs/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/"
    compression_format = "GZIP"

    cloudwatch_logging_options {
      enabled         = true
      log_group_name  = aws_cloudwatch_log_group.firehose.name
      log_stream_name = aws_cloudwatch_log_stream.firehose.name
    }
  }
}

# --- Optional CIS standard (off by default: extra findings = extra $/noise) --

resource "aws_securityhub_standards_subscription" "cis" {
  count         = var.enable_cis_standard ? 1 : 0
  standards_arn = "arn:aws:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.main]
}

# --- Budget ----------------------------------------------------------------

resource "aws_budgets_budget" "monthly" {
  name         = "${var.name}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = var.alarm_email == null ? [] : [80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alarm_email]
    }
  }
}
