output "security_topic_arn" {
  value = aws_sns_topic.security.arn
}

output "trail_bucket" {
  value = aws_s3_bucket.trail.id
}

output "guardduty_detector_id" {
  value = aws_guardduty_detector.main.id
}

output "audit_archive_bucket" {
  description = "Persistent bucket for evidence bundles and exported app logs (survives prod destroy)."
  value       = aws_s3_bucket.audit_archive.id
}

output "trail_log_group_name" {
  description = "CloudWatch log group receiving the management-event trail."
  value       = aws_cloudwatch_log_group.trail.name
}

output "central_log_firehose_arn" {
  description = "Firehose ARN prod/dev subscription filters point at so app + WAF logs survive destroy."
  value       = aws_kinesis_firehose_delivery_stream.central_logs.arn
}
