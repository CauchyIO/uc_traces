# Named outputs: names and IDs only, no secret and no token.

output "workspace_host" {
  description = "Host the Databricks provider is configured for."
  value       = local.host
}

output "destination_prefix" {
  description = "Table prefix <catalog>.<schema>.<table_prefix> of the governed tables."
  value       = module.otel_tables.prefix
}

output "otel_tables" {
  description = "The three Zerobus OTLP v2 tables, keyed spans, logs, metrics."
  value       = module.otel_tables.expected_tables
}

output "identity_mapping_table" {
  description = "Private owner alias -> account principal lookup."
  value       = local.identity_mapping_fqn
}

output "trace_access_table" {
  description = "Private per-trace ledger: owner alias, compartment, sensitivity, release state."
  value       = local.trace_access_fqn
}

output "policy_names" {
  description = "Schema-scoped ABAC policies on the telemetry schema."
  value       = module.abac.policy_names
}

output "protected_tables" {
  description = "Tables readers may SELECT (policy-covered), keyed by kind."
  value       = module.abac.protected_tables
}

output "coverage_revision" {
  description = "Verified column-coverage and policy-readback revision the reader grants were issued against."
  value       = module.abac.coverage_revision
}

output "audiences" {
  description = "Who holds which audience (names only)."
  value       = { owner = var.owner_principals, coach = var.coach_group, admin = var.admin_group, ingest = var.ingest_principal }
}

output "loader_arguments" {
  description = "Arguments that point scripts/load_otel_adls.py at this deployment; add --source-path and --checkpoint-path."
  value = [
    "--destination-prefix", module.otel_tables.prefix,
    "--trace-access-table", local.trace_access_fqn,
    "--source-namespace", var.source_namespace,
    "--compartment-rules", jsonencode(module.abac.compartment_rules),
  ]
}
