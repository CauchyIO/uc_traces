output "trace_location" {
  description = "Resolved table prefix <catalog>.<schema>.<table_prefix> (read back from the backend)."
  value       = data.external.discovery.result.prefix
}

output "otel_tables" {
  description = "Fully qualified physical tables, verified to exist, keyed spans/logs/metrics/annotations."
  value       = { for kind in ["spans", "logs", "metrics", "annotations"] : kind => data.external.discovery.result[kind] }
}

output "expected_tables" {
  description = "The documented table names for the desired prefix, known at plan time. Equal to otel_tables (postcondition)."
  value       = local.expected_tables
}

output "location_id" {
  description = "Telemetry destination ID of the location, when the backend reports one."
  value       = data.external.discovery.result.location_id
}

output "binding_id" {
  description = "ID of the reconciliation resource; changes only when the binding is (re)applied."
  value       = terraform_data.binding.id
}
