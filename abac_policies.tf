# Governed tags, row filter, column masks and identity mapping over the three OTel tables, in place.
# Reader grants (databricks.tf, reader_select) depend on this module's readback.
module "abac" {
  source = "./modules/uc_abac_policies"

  databricks_profile     = var.databricks_profile
  workspace_host         = local.host
  sql_warehouse_id       = data.databricks_sql_warehouse.this.id
  catalog_name           = databricks_catalog.traces.name
  telemetry_schema_name  = databricks_schema.telemetry.name
  governance_schema_name = databricks_schema.governance.name
  destination_prefix     = module.otel_tables.prefix
  tables                 = module.otel_tables.expected_tables
  verified_tables        = module.otel_tables.otel_tables
  identity_mapping_table = local.identity_mapping_fqn
  trace_access_table     = local.trace_access_fqn
  source_namespace       = var.source_namespace
  identity_mappings      = var.owner_principals
  admin_group            = var.admin_group
  coach_group            = var.coach_group
  ingest_principal       = var.ingest_principal
  tag_namespace          = var.tag_namespace
  manage_tag_policies    = var.manage_tag_policies
  coverage_profile       = var.coverage_profile
  coverage_file          = var.coverage_file
  compartment_rules      = var.compartment_rules

  # The lookup tables must exist before the functions that read them and the MERGE that fills one of them.
  lookup_table_ids = [databricks_sql_table.identity_mapping.id, databricks_sql_table.trace_access.id]
}
