# The reference deployment: a catalog, a telemetry schema with the three Zerobus OTLP v2 tables, a private
# governance schema with the two lookups the row filter reads, and the per-principal Unity Catalog grants.
# First-apply order: schemas and lookups -> OTel tables -> ABAC (abac_policies.tf) -> reader grants.

locals {
  host                 = startswith(data.databricks_current_config.this.host, "https://") ? trimsuffix(data.databricks_current_config.this.host, "/") : "https://${trimsuffix(data.databricks_current_config.this.host, "/")}"
  governance           = "${var.catalog_name}.${var.governance_schema_name}"
  identity_mapping_fqn = "${local.governance}.identity_mapping"
  trace_access_fqn     = "${local.governance}.trace_access"

  # The three reader audiences. Admin is a data reader with an override inside the policy functions, not a deployer.
  readers = distinct(concat(values(var.owner_principals), [var.coach_group, var.admin_group]))

  # The ledger, in the column order of TRACE_ACCESS_COLUMNS in scripts/trace_contract.py.
  trace_access_columns = [
    { name = "destination_prefix", comment = "Table prefix <catalog>.<schema>.<table_prefix> the trace was written to." },
    { name = "otel_trace_id", comment = "32-hex OTel trace ID: the key the row filter looks up." },
    { name = "source_namespace", comment = "Namespace of source_author_key; joins identity_mapping." },
    { name = "source_author_key", comment = "Owner alias the source recorded, or unknown." },
    { name = "session_key", comment = "Session the trace belongs to." },
    { name = "compartment", comment = "Axis 2: general, or a restricted compartment. Non-admins read general only." },
    { name = "sensitivity", comment = "Axis 3: ordinary or restricted. Non-admins read ordinary only." },
    { name = "release_state", comment = "Axis 4: pending, published or withheld. Non-admins read published only." },
  ]
}

# The workspace the provider is configured for; policy_ddl.py compares its CLI host against it.
data "databricks_current_config" "this" {}

# An existing, shared warehouse: read by ID only. Its ACL is not managed here (that would take ownership of
# every other user's CAN USE); give each reader CAN USE yourself.
data "databricks_sql_warehouse" "this" {
  id = var.sql_warehouse_id
}

resource "databricks_catalog" "traces" {
  name          = var.catalog_name
  comment       = "Governed agent telemetry: Zerobus OTLP v2 tables under Unity Catalog ABAC."
  storage_root  = var.catalog_storage_root
  force_destroy = var.force_destroy
}

resource "databricks_schema" "telemetry" {
  catalog_name  = databricks_catalog.traces.name
  name          = var.schema_name
  comment       = "Zerobus OTLP v2 spans, logs and metrics; the scope of every ABAC policy."
  force_destroy = var.force_destroy
}

resource "databricks_schema" "governance" {
  catalog_name  = databricks_catalog.traces.name
  name          = var.governance_schema_name
  comment       = "Private policy lookups and functions. No reader grants; outside the policy scope."
  force_destroy = var.force_destroy
}

# Owner alias -> account principal. modules/uc_abac_policies owns the rows; the row filter reads them.
resource "databricks_sql_table" "identity_mapping" {
  catalog_name       = databricks_catalog.traces.name
  schema_name        = databricks_schema.governance.name
  name               = "identity_mapping"
  table_type         = "MANAGED"
  data_source_format = "DELTA"
  warehouse_id       = data.databricks_sql_warehouse.this.id
  comment            = "Private: one enabled account principal per source author alias. Readers hold no privilege here."

  dynamic "column" {
    for_each = [["source_namespace", "string"], ["source_author_key", "string"], ["account_principal", "string"], ["enabled", "boolean"]]
    content {
      name     = column.value[0]
      type     = column.value[1]
      nullable = false
    }
  }
}

# One row per trace, written only by the trusted ingest principal. Span and log rows carry a trace ID but no
# owner, and a caller-supplied span attribute must never grant access, so the row filter keys on this ledger.
# Every column is NOT NULL and has no default: a writer states all three axes for every trace.
resource "databricks_sql_table" "trace_access" {
  catalog_name       = databricks_catalog.traces.name
  schema_name        = databricks_schema.governance.name
  name               = "trace_access"
  table_type         = "MANAGED"
  data_source_format = "DELTA"
  warehouse_id       = data.databricks_sql_warehouse.this.id
  comment            = "Private ledger: per trace, its owner alias and its compartment, sensitivity and release state."

  dynamic "column" {
    for_each = local.trace_access_columns
    content {
      name     = column.value.name
      type     = "string"
      comment  = column.value.comment
      nullable = false
    }
  }
}

module "otel_tables" {
  source = "./modules/uc_otel_tables"

  catalog_name = databricks_catalog.traces.name
  schema_name  = databricks_schema.telemetry.name
  table_prefix = var.table_prefix
  warehouse_id = data.databricks_sql_warehouse.this.id
}

# --- Unity Catalog grants ---------------------------------------------------------------------------------------

resource "databricks_grant" "use_catalog" {
  for_each   = toset(concat(local.readers, [var.ingest_principal]))
  catalog    = databricks_catalog.traces.name
  principal  = each.value
  privileges = ["USE_CATALOG"]
}

resource "databricks_grant" "use_telemetry_schema" {
  for_each   = toset(concat(local.readers, [var.ingest_principal]))
  schema     = databricks_schema.telemetry.id
  principal  = each.value
  privileges = ["USE_SCHEMA"]
}

# Readers: SELECT on the policy-covered tables only, and only after the ABAC module has verified the column
# coverage, the policy definitions and the tag assignments.
resource "databricks_grant" "reader_select" {
  for_each   = { for pair in setproduct(local.readers, keys(module.abac.protected_tables)) : "${pair[0]}|${pair[1]}" => { principal = pair[0], table = module.otel_tables.expected_tables[pair[1]] } }
  table      = each.value.table
  principal  = each.value.principal
  privileges = ["SELECT"]

  depends_on = [module.abac]
}

# Admin: also the grant-only tables (raw metrics). No reader policy reaches them.
resource "databricks_grant" "admin_select_grant_only" {
  for_each   = module.abac.admin_only_tables
  table      = each.value
  principal  = var.admin_group
  privileges = ["SELECT"]

  depends_on = [module.abac]
}

# Ingest: explicit SELECT and MODIFY on the three OTel tables and on the ledger, nothing else in governance.
resource "databricks_grant" "ingest_tables" {
  for_each   = module.otel_tables.otel_tables
  table      = each.value
  principal  = var.ingest_principal
  privileges = ["SELECT", "MODIFY"]
}

resource "databricks_grant" "ingest_governance_schema" {
  schema     = databricks_schema.governance.id
  principal  = var.ingest_principal
  privileges = ["USE_SCHEMA"]
}

resource "databricks_grant" "ingest_trace_access" {
  table      = databricks_sql_table.trace_access.id
  principal  = var.ingest_principal
  privileges = ["SELECT", "MODIFY"]
}
