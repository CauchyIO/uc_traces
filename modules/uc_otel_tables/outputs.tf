output "prefix" {
  description = "Full table-prefix location <catalog>.<schema>.<table_prefix>."
  value       = local.prefix
}

output "expected_tables" {
  description = "Plan-time-known table names keyed spans/logs/metrics (matches modules/uc_abac_policies var.tables)."
  value       = { for kind, spec in local.table_specs : kind => "${var.catalog_name}.${var.schema_name}.${spec.name}" }
}

output "otel_tables" {
  description = "Created table IDs keyed spans/logs/metrics (matches modules/uc_abac_policies var.verified_tables)."
  value       = { for kind, tbl in databricks_sql_table.otel : kind => tbl.id }
}
