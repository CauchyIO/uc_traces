# Binds an MLflow experiment to a Unity Catalog table-prefix trace location through uc_trace_location.py
# (V5 /api/5.0/mlflow/tracing/locations + trace-location:link) and verifies the four physical tables.
#
# Plan-time behaviour on an existing deployment:
#   * healthy:  both reads succeed and nothing changes (terraform plan -detailed-exitcode returns 0);
#   * unbound:  the discovery read fails the plan and prints the repair command;
#   * repair:   terraform plan -replace=module.trace_location.terraform_data.binding -out=repair.tfplan
#               makes the binding unknown, so discovery is deferred to apply, after ensure has run.

locals {
  helper         = "${path.module}/uc_trace_location.py"
  profile        = var.databricks_profile == null ? "" : var.databricks_profile
  desired_prefix = "${var.catalog_name}.${var.schema_name}.${var.table_prefix}"
  # Bump only when the binding protocol itself changes. A file hash would replace the binding on any edit,
  # which defers discovery and makes every downstream table name unknown for one plan.
  helper_revision = "uc_trace_location/v5-link/1"
  expected_tables = {
    for kind in ["spans", "logs", "metrics", "annotations"] : kind => "${local.desired_prefix}_otel_${kind}"
  }
}

data "external" "binding_state" {
  program = ["python3", local.helper, "read"]

  query = {
    profile       = local.profile
    host          = var.workspace_host
    experiment_id = var.experiment_id
    catalog       = var.catalog_name
    schema        = var.schema_name
    table_prefix  = var.table_prefix
    schema_id     = var.schema_id # Defers the read until the schema exists on the first apply.
  }
}

resource "terraform_data" "binding" {
  input = {
    script        = local.helper
    profile       = local.profile
    host          = var.workspace_host
    experiment_id = var.experiment_id
    catalog       = var.catalog_name
    schema        = var.schema_name
    table_prefix  = var.table_prefix
    warehouse_id  = var.sql_warehouse_id
  }

  # Desired identity and helper revision only. A transient bound/drifted string here would replace the
  # binding after every healthy first apply.
  triggers_replace = [local.desired_prefix, var.experiment_id, local.helper_revision]

  provisioner "local-exec" {
    command = "python3 \"$UC_TRACE_SCRIPT\" ensure"
    environment = {
      UC_TRACE_SCRIPT        = self.input.script
      UC_TRACE_PROFILE       = self.input.profile
      UC_TRACE_HOST          = self.input.host
      UC_TRACE_EXPERIMENT_ID = self.input.experiment_id
      UC_TRACE_CATALOG       = self.input.catalog
      UC_TRACE_SCHEMA        = self.input.schema
      UC_TRACE_TABLE_PREFIX  = self.input.table_prefix
      UC_TRACE_WAREHOUSE_ID  = self.input.warehouse_id
    }
  }

  # No destroy provisioner. Several experiments may share a location, tables can hold retained data, and the
  # installed client's unlink-location operation takes a different (schema-based) location type. Destroying this
  # resource releases Terraform bookkeeping only; table deletion is an explicit operator step (README, teardown).
}

data "external" "discovery" {
  program = ["python3", local.helper, "discover"]

  query = {
    profile       = local.profile
    host          = var.workspace_host
    experiment_id = var.experiment_id
    catalog       = var.catalog_name
    schema        = var.schema_name
    table_prefix  = var.table_prefix
    binding_id    = terraform_data.binding.id
  }

  lifecycle {
    postcondition {
      condition     = alltrue([for kind, name in local.expected_tables : self.result[kind] == name])
      error_message = "Discovered trace tables differ from the documented <prefix>_otel_<kind> names; downstream tags and grants are keyed on those names. Operator decision required."
    }
  }
}
