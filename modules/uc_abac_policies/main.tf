# Unity Catalog ABAC over Zerobus OTLP v2 tables, in place: governed tags, the policy functions and nine
# schema-scoped policies (one row filter, one mask per column class).
# Order: tag definitions -> coverage check (describe) -> tag assignments -> DDL (apply) -> readback (verify).
# Reader grants in the caller depend on this module's verified outputs.

locals {
  coverage_files    = { mlflow = "coverage.json", claude_code = "coverage_claude_code.json" }
  coverage          = jsondecode(file(coalesce(var.coverage_file, "${path.module}/${local.coverage_files[var.coverage_profile]}")))
  compartment_rules = var.compartment_rules == null ? tomap(jsondecode(file("${path.module}/compartments.json")).rules) : var.compartment_rules

  gov       = "${var.catalog_name}.${var.governance_schema_name}"
  telemetry = "${var.catalog_name}.${var.telemetry_schema_name}"
  helper    = "${path.module}/policy_ddl.py"
  profile   = var.databricks_profile == null ? "" : var.databricks_profile

  # The vocabularies of the governed tags. A mask class is physical: it names the one type-correct mask
  # policy of a column. A payload class is semantic: it names what the data is (see README, Sensitivity).
  tag_keys             = { for axis in ["scope", "class", "sensitivity"] : axis => "${var.tag_namespace}_${axis}" }
  mask_classes         = ["text", "attributes", "log_body", "events", "links", "status", "resource", "scope"]
  payload_classes      = ["structural", "identifier", "metadata", "prompt_payload", "tool_payload", "secret_bearing"]
  coach_masked_classes = ["prompt_payload", "tool_payload", "secret_bearing"]

  defined_tables    = { for kind, name in var.tables : kind => name if name != null }
  protected_tables  = { for kind, _ in local.coverage.reader_tables : kind => local.defined_tables[kind] }
  admin_only_tables = { for kind in local.coverage.admin_only_tables : kind => local.defined_tables[kind] if contains(keys(local.defined_tables), kind) }

  # "<table kind>.<column>" => where the column lives and its two classes, for every reader-table column.
  columns = merge([
    for kind, spec in local.coverage.reader_tables : {
      for column, c in spec.columns : "${kind}.${column}" => {
        entity      = "${var.tables[kind]}.${column}"
        key         = "${split(".", var.tables[kind])[2]}.${column}"
        class       = c.class
        sensitivity = c.sensitivity
      }
    }
  ]...)
  class_tagged = { for k, c in local.columns : k => c if c.class != "structural" }

  aliases = keys(var.identity_mappings) # lexicographic, so the parameter indices are stable
  sql_array = {
    allowlist = keys(local.coverage.attribute_sensitivity)
    payload   = [for key, class in local.coverage.attribute_sensitivity : key if contains(local.coach_masked_classes, class)]
  }

  template_vars = {
    identity_mapping_table     = var.identity_mapping_table
    trace_access_table         = var.trace_access_table
    governance_schema          = local.gov
    telemetry_schema           = local.telemetry
    admin_group_literal        = "'${var.admin_group}'"
    coach_group_literal        = "'${var.coach_group}'"
    destination_prefix_literal = "'${var.destination_prefix}'"
    attribute_allowlist        = "array(${join(", ", [for key in local.sql_array.allowlist : "'${key}'"])})"
    payload_attribute_keys     = "array(${join(", ", [for key in local.sql_array.payload : "'${key}'"])})"
    compartment_cases          = join("\n  ", [for name, pattern in local.compartment_rules : "WHEN v RLIKE r'${pattern}' THEN '${name}'"])
    events_type                = local.coverage.mask_types.events
    links_type                 = local.coverage.mask_types.links
    status_type                = local.coverage.mask_types.status
    resource_type              = local.coverage.mask_types.resource
    scope_type                 = local.coverage.mask_types.scope
    policy_prefix              = var.tag_namespace
    reader_principals          = join(", ", [for p in var.reader_principals : "`${p}`"])
    exempt_principals          = "`${var.ingest_principal}`"
    table_tag                  = local.tag_keys.scope
    column_tag                 = local.tag_keys.class
    mapping_rows               = join(",\n    ", [for i, alias in local.aliases : "(:source_namespace, :alias_${i}, :principal_${i})"])
  }

  # One section per template, in dependency order. The mask policy template is rendered once per class.
  sections = concat(
    [for name in ["identity_mapping", "row_filter", "masks"] : {
      name = name
      sql  = templatefile("${path.module}/sql/${name}.sql.tftpl", local.template_vars)
    }],
    [{
      name = "policies"
      sql = join("\n", concat(
        [templatefile("${path.module}/sql/policy_row_filter.sql.tftpl", local.template_vars)],
        [for class in local.mask_classes : templatefile("${path.module}/sql/policy_mask.sql.tftpl", merge(local.template_vars, { mask_class = class }))],
      ))
    }],
  )

  params = merge(
    { source_namespace = var.source_namespace },
    { for i, alias in local.aliases : "alias_${i}" => alias },
    { for i, alias in local.aliases : "principal_${i}" => var.identity_mappings[alias] },
  )

  bundle = jsonencode({
    warehouse_id     = var.sql_warehouse_id
    sections         = local.sections
    params           = local.params
    telemetry_schema = local.telemetry
    column_tags = {
      (local.tag_keys.class)       = { for k, c in local.class_tagged : c.key => c.class }
      (local.tag_keys.sensitivity) = { for k, c in local.columns : c.key => c.sensitivity }
    }
    identity_mapping_table = var.identity_mapping_table
    identity_mappings      = var.identity_mappings
  })
}

resource "databricks_tag_policy" "scope" {
  count       = var.manage_tag_policies ? 1 : 0
  tag_key     = local.tag_keys.scope
  description = "uc_traces: which trace tables a policy covers (trace_keyed) and which stay grant-only (admin_only)."
  values      = [{ name = "trace_keyed" }, { name = "admin_only" }]
}

resource "databricks_tag_policy" "class" {
  count       = var.manage_tag_policies ? 1 : 0
  tag_key     = local.tag_keys.class
  description = "uc_traces: the one mask class of each OTel column; trace_id is the unmasked row-filter key."
  values      = [for c in concat(["trace_id"], local.mask_classes) : { name = c }]
}

resource "databricks_tag_policy" "sensitivity" {
  count       = var.manage_tag_policies ? 1 : 0
  tag_key     = local.tag_keys.sensitivity
  description = "uc_traces: the semantic payload class of each OTel column, from structural to secret_bearing."
  values      = [for c in local.payload_classes : { name = c }]
}

# Coverage: the profile must be consistent with itself and with every top-level column of every reader table.
data "external" "columns" {
  program = ["python3", local.helper, "describe"]

  query = {
    profile      = local.profile
    host         = var.workspace_host
    warehouse_id = var.sql_warehouse_id
    tables       = jsonencode(local.defined_tables)
    coverage     = jsonencode(local.coverage)
    discovered   = jsonencode(var.verified_tables) # unknown until the tables exist: defers this read
  }

  lifecycle {
    postcondition {
      condition     = jsonencode({ for k, v in var.verified_tables : k => v if v != null }) == jsonencode(local.defined_tables)
      error_message = "The verified trace tables differ from the names the tags and grants are keyed on."
    }
  }
}

resource "databricks_entity_tag_assignment" "trace_keyed" {
  for_each    = local.protected_tables
  entity_type = "tables"
  entity_name = each.value
  tag_key     = local.tag_keys.scope
  tag_value   = "trace_keyed"

  depends_on = [databricks_tag_policy.scope, data.external.columns]
}

resource "databricks_entity_tag_assignment" "admin_only" {
  for_each    = local.admin_only_tables
  entity_type = "tables"
  entity_name = each.value
  tag_key     = local.tag_keys.scope
  tag_value   = "admin_only"

  depends_on = [databricks_tag_policy.scope, data.external.columns]
}

resource "databricks_entity_tag_assignment" "column_class" {
  for_each    = local.class_tagged
  entity_type = "columns"
  entity_name = each.value.entity
  tag_key     = local.tag_keys.class
  tag_value   = each.value.class

  depends_on = [databricks_tag_policy.class, data.external.columns]
}

resource "databricks_entity_tag_assignment" "column_sensitivity" {
  for_each    = local.columns
  entity_type = "columns"
  entity_name = each.value.entity
  tag_key     = local.tag_keys.sensitivity
  tag_value   = each.value.sensitivity

  depends_on = [databricks_tag_policy.sensitivity, data.external.columns]
}

# One writer for every function and policy: this resource. CREATE OR REPLACE swaps definitions in place, so
# an update never leaves a table unprotected. There is deliberately no destroy provisioner: a replacement
# would otherwise drop the policies before or after recreating them (see README, Teardown).
resource "terraform_data" "policy_sql" {
  input = {
    script  = local.helper
    profile = local.profile
    host    = var.workspace_host
    bundle  = local.bundle
  }

  triggers_replace = [sha256(local.bundle), join(",", var.lookup_table_ids)]

  provisioner "local-exec" {
    command = "python3 \"$UC_ABAC_SCRIPT\" apply"
    environment = {
      UC_ABAC_SCRIPT  = self.input.script
      UC_ABAC_PROFILE = self.input.profile
      UC_ABAC_HOST    = self.input.host
      UC_ABAC_BUNDLE  = self.input.bundle
    }
  }

  depends_on = [
    databricks_entity_tag_assignment.trace_keyed,
    databricks_entity_tag_assignment.admin_only,
    databricks_entity_tag_assignment.column_class,
    databricks_entity_tag_assignment.column_sensitivity,
  ]
}

# Readback: routine bodies, policy arguments and principals, column tags, identity rows, acceptance checks.
data "external" "verify" {
  program = ["python3", local.helper, "verify"]

  query = {
    profile    = local.profile
    host       = var.workspace_host
    bundle     = local.bundle
    applied_id = terraform_data.policy_sql.id
    columns    = data.external.columns.result.coverage_revision
  }
}
