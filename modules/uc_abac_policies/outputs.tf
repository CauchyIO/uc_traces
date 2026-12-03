output "function_names" {
  description = "Fully qualified policy functions owned by this module."
  value       = { for f in ["audience", "can_read_trace", "classify_compartment", "classify_sensitivity", "scrub_credentials", "redact_paths", "mask_text", "mask_attributes", "mask_log_body", "mask_events", "mask_links", "mask_status", "mask_resource", "mask_scope"] : f => "${local.gov}.${f}" }
}

output "policy_names" {
  description = "Schema-scoped ABAC policies on the telemetry schema: one row filter, one mask per column class."
  value       = [for p in concat(["trace_visibility"], [for class in local.mask_classes : "mask_${class}"]) : "${var.tag_namespace}_${p}"]
}

output "protected_tables" {
  description = "Reader tables covered by the row filter and the masks, keyed by kind. Only these get reader grants."
  value       = local.protected_tables
}

output "admin_only_tables" {
  description = "Tables kept grant-only (no reader SELECT): metrics, and annotations where present."
  value       = local.admin_only_tables
}

output "tag_keys" {
  description = "Governed tag keys: table scope, column mask class and column sensitivity."
  value       = local.tag_keys
}

output "compartment_rules" {
  description = "The effective restricted-compartment rules. Hand the same map to every writer of trace_access."
  value       = local.compartment_rules
}

output "coverage_revision" {
  description = "Digest of the verified physical column set and the read-back policy definitions. Reader grants key on it."
  value       = "${data.external.columns.result.coverage_revision}:${data.external.verify.result.revision}"
}

output "statement_bundle" {
  description = "The rendered DDL bundle policy_ddl.py executes (names, SQL and identity-mapping parameters; no secrets)."
  value       = local.bundle
}
