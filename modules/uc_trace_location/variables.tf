# Public interface of the trace-location bridge. Validated here so another repository can call the module directly.

variable "databricks_profile" {
  description = "Optional CLI profile; null/empty uses Databricks unified authentication from the environment. Must resolve to the same workspace and principal as the provider."
  type        = string
  default     = null

  validation {
    condition     = var.databricks_profile == null ? true : trimspace(var.databricks_profile) != ""
    error_message = "databricks_profile must be null or a nonempty profile name."
  }
}

variable "workspace_host" {
  description = "Host the Databricks provider is configured for (data.databricks_current_config.host). The helper refuses to run when the CLI resolves another workspace."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+/?$", var.workspace_host))
    error_message = "workspace_host must be an https:// workspace URL without a path."
  }
}

variable "experiment_id" {
  description = "Numeric ID of the destination experiment (databricks_mlflow_experiment.<name>.id). This module is the only caller that binds it."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9]+$", var.experiment_id))
    error_message = "experiment_id must be the numeric MLflow experiment ID."
  }
}

variable "schema_id" {
  description = "Provider ID of the telemetry schema. Unused by the helper; it defers the first read until the schema exists."
  type        = string
  nullable    = false
}

variable "catalog_name" {
  description = "Catalog of the trace location."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.catalog_name))
    error_message = "catalog_name must be a lowercase identifier (letters, digits, underscores; starting with a letter)."
  }
}

variable "schema_name" {
  description = "Schema that will hold the four MLflow-created OTel tables."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.schema_name))
    error_message = "schema_name must be a lowercase identifier."
  }
}

variable "table_prefix" {
  description = "Table prefix: the tables become <prefix>_otel_spans, _otel_logs, _otel_metrics and _otel_annotations."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.table_prefix))
    error_message = "table_prefix must be a lowercase identifier."
  }
}

variable "sql_warehouse_id" {
  description = "Existing SQL warehouse the V5 location create uses to provision the tables."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{16}$", var.sql_warehouse_id))
    error_message = "sql_warehouse_id must be a 16-character lowercase hex SQL warehouse ID."
  }
}
