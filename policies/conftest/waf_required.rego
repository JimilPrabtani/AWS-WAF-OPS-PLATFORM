package main

import rego.v1

# No internet-facing entry point may be created without a Web ACL. This is the
# project's central claim expressed as a gate: if someone later adds a
# distribution and forgets the WAF, the pipeline fails rather than the site
# quietly becoming unprotected.

deny contains msg if {
	dist := input.resource_changes[_]
	dist.type == "aws_cloudfront_distribution"
	dist.change.after != null

	not has_web_acl(dist)

	msg := sprintf("%s has no web_acl_id. An unprotected distribution is the defect this project exists to fix.", [dist.address])
}

deny contains msg if {
	lb := input.resource_changes[_]
	lb.type == "aws_lb"
	lb.change.after.internal == false
	lb.change.after != null

	not has_association(lb)

	msg := sprintf("%s is internet-facing but no aws_wafv2_web_acl_association is planned.", [lb.address])
}

has_web_acl(dist) if {
    dist.change.after.web_acl_id
}

# A fresh plan has an unknown ARN. Require a reference to the WAF module.
has_web_acl(dist) if {
    dist.address == "module.site.aws_cloudfront_distribution.site"
    dist.change.after_unknown.web_acl_id
    input.configuration.root_module.module_calls.site.expressions.web_acl_arn.references[_] == "module.waf.web_acl_arn"
    acl := input.resource_changes[_]
    acl.address == "module.waf.aws_wafv2_web_acl.this"
    acl.change.after != null
}

has_association(lb) if {
	assoc := input.resource_changes[_]
	assoc.type == "aws_wafv2_web_acl_association"
    assoc.change.after != null
    lb.change.after.arn
    assoc.change.after.resource_arn == lb.change.after.arn
}

has_association(lb) if {
    lb.address == "module.target.aws_lb.this"
    assoc := input.resource_changes[_]
    assoc.address == "aws_wafv2_web_acl_association.alb"
    assoc.change.after != null
    resource := input.configuration.root_module.resources[_]
    resource.address == assoc.address
    resource.expressions.resource_arn.references[_] == "module.target.alb_arn"
    resource.expressions.web_acl_arn.references[_] == "module.waf.web_acl_arn"
}
