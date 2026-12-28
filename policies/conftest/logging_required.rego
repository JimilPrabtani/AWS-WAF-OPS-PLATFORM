package main

import rego.v1

# The prototype never enabled WAF logging, so its threat detection ran on
# sampled data and every count it produced was unreliable. A Web ACL without a
# logging configuration is therefore not acceptable here.

deny contains msg if {
	acl := input.resource_changes[_]
	acl.type == "aws_wafv2_web_acl"
	acl.change.after != null

	not has_logging(acl)

	msg := sprintf("%s has no aws_wafv2_web_acl_logging_configuration. Without a request log, every detection downstream is guesswork.", [acl.address])
}

has_logging(acl) if {
	cfg := input.resource_changes[_]
	cfg.type == "aws_wafv2_web_acl_logging_configuration"
    cfg.change.after != null
    acl.change.after.arn
    cfg.change.after.resource_arn == acl.change.after.arn
}

has_logging(acl) if {
    acl.address == "module.waf.aws_wafv2_web_acl.this"
    cfg := input.resource_changes[_]
    cfg.address == "module.waf.aws_wafv2_web_acl_logging_configuration.this[0]"
    cfg.change.after != null
    resource := input.configuration.root_module.module_calls.waf.module.resources[_]
    resource.address == "aws_wafv2_web_acl_logging_configuration.this"
    resource.expressions.resource_arn.references[_] == "aws_wafv2_web_acl.this.arn"
}
