# Public interface of the ABAC module. It governs tables it does not create: pass the Zerobus OTLP v2 tables of
# modules/uc_otel_tables, or those of an MLflow trace location (modules/uc_trace_location).

variable "databricks_profile" {
  description = "Optional CLI profile for policy_ddl.py; null/empty uses unified authentication. Same workspace and principal as the provider."
  type        = string
  default     = null
}

variable "workspace_host" {
  description = "Provider host; policy_ddl.py refuses to run against another workspace."
  type        = string
  nullable    = false
}

variable "sql_warehouse_id" {
  description = "Existing SQL warehouse that executes the DDL and the readback queries."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{16}$", var.sql_warehouse_id))
    error_message = "sql_warehouse_id must be a 16-character lowercase hex SQL warehouse ID."
  }
}

variable "catalog_name" {
  description = "Catalog holding the telemetry and governance schemas."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.catalog_name))
    error_message = "catalog_name must be a lowercase identifier."
  }
}

variable "telemetry_schema_name" {
  description = "Schema holding the Zerobus OTLP v2 tables; every policy is scoped to it."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.telemetry_schema_name))
    error_message = "telemetry_schema_name must be a lowercase identifier."
  }
}

variable "governance_schema_name" {
  description = "Schema holding the policy functions and the private lookup tables. Must lie outside the telemetry policy scope."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.governance_schema_name))
    error_message = "governance_schema_name must be a lowercase identifier."
  }

  validation {
    condition     = var.governance_schema_name != var.telemetry_schema_name
    error_message = "The lookup tables must live outside the telemetry schema: a policy on a lookup the row filter reads is a nested policy, which Unity Catalog rejects."
  }
}

variable "destination_prefix" {
  description = "Table prefix <catalog>.<schema>.<table_prefix> of the governed tables; trace_access rows are scoped to it."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$", var.destination_prefix))
    error_message = "destination_prefix must be <catalog>.<schema>.<table_prefix>."
  }
}

variable "tables" {
  description = "Plan-time-known physical tables keyed spans/logs/metrics, plus annotations for an MLflow trace location."
  type = object({
    spans       = string
    logs        = string
    metrics     = string
    annotations = optional(string)
  })
  nullable = false
}

variable "identity_mapping_table" {
  description = "Fully qualified identity_mapping table in the governance schema."
  type        = string
  nullable    = false
}

variable "trace_access_table" {
  description = "Fully qualified trace_access ledger in the governance schema: one row per trace with its owner alias, compartment, sensitivity and release_state."
  type        = string
  nullable    = false
}

variable "source_namespace" {
  description = "Namespace of the identity-mapping rows this deployment owns (other namespaces are left alone). Writers stamp the same value on their trace_access rows."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_-]*$", var.source_namespace))
    error_message = "source_namespace must be lowercase letters, digits, hyphens and underscores."
  }
}

variable "identity_mappings" {
  description = "Owner audience: source author alias -> account principal. One active mapping per alias; no principal twice."
  type        = map(string)
  nullable    = false

  validation {
    condition     = length(var.identity_mappings) > 0 && length(distinct([for p in values(var.identity_mappings) : lower(p)])) == length(var.identity_mappings)
    error_message = "identity_mappings must be nonempty and map no account principal from two aliases."
  }

  validation {
    condition     = alltrue([for k, v in var.identity_mappings : can(regex("^[a-z0-9][a-z0-9._-]*$", k)) && can(regex("^[^`'\"\\\\\\r\\n]+$", v))])
    error_message = "Aliases must be lowercase; principals must not contain quotes, backticks, backslashes or newlines."
  }
}

variable "admin_group" {
  description = "Admin audience: account group that reads every trace unmasked, whatever its compartment, sensitivity or release state."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[^`'\"\\\\\\r\\n]+$", var.admin_group))
    error_message = "admin_group must not contain quotes, backticks, backslashes or newlines."
  }
}

variable "coach_group" {
  description = "Coach audience: account group that reads every owner's general, ordinary, published traces with payloads masked."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[^`'\"\\\\\\r\\n]+$", var.coach_group))
    error_message = "coach_group must not contain quotes, backticks, backslashes or newlines."
  }
}

variable "ingest_principal" {
  description = "Ingest audience: the trusted loader or Zerobus principal, exempt from every policy (EXCEPT). Application ID of a service principal, or a user/group name."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[^`'\"\\\\\\r\\n]+$", var.ingest_principal))
    error_message = "ingest_principal must not contain quotes, backticks, backslashes or newlines."
  }
}

variable "reader_principals" {
  description = "Principals every policy applies to. `account users` covers everyone; grants still decide who can select at all."
  type        = list(string)
  default     = ["account users"]
  nullable    = false

  validation {
    condition     = length(var.reader_principals) > 0 && alltrue([for p in var.reader_principals : can(regex("^[^`'\"\\\\\\r\\n]+$", p))])
    error_message = "reader_principals must be nonempty names without quotes, backticks, backslashes or newlines."
  }
}

variable "tag_namespace" {
  description = "Prefix of the three account-level governed tag keys (<namespace>_scope, <namespace>_class, <namespace>_sensitivity) and of the policy names."
  type        = string
  default     = "uc_traces"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{0,40}$", var.tag_namespace))
    error_message = "tag_namespace must be a lowercase identifier."
  }
}

variable "manage_tag_policies" {
  description = "Create the three governed tag definitions. false adopts existing account-level definitions with the same keys and values (verified by the policy readback)."
  type        = bool
  default     = true
  nullable    = false
}

variable "coverage_profile" {
  description = "Built-in coverage profile when coverage_file is null: 'mlflow' (coverage.json) or 'claude_code' (coverage_claude_code.json)."
  type        = string
  default     = "mlflow"
  nullable    = false

  validation {
    condition     = contains(["mlflow", "claude_code"], var.coverage_profile)
    error_message = "coverage_profile must be 'mlflow' or 'claude_code'."
  }
}

variable "coverage_file" {
  description = "Custom coverage profile (JSON, same shape as coverage.json). Overrides coverage_profile when set."
  type        = string
  default     = null
}

variable "compartment_rules" {
  description = "Restricted compartment -> regular expression that assigns it (rendered into governance.classify_compartment; pass the same map to the loader). Rules are tried in compartment-name order; no match means general. Null uses compartments.json. Patterns must be valid in Java and Python and spell quotes as \\x22 and \\x27."
  type        = map(string)
  default     = null

  validation {
    condition     = var.compartment_rules == null ? true : length(var.compartment_rules) > 0 && alltrue([for name, pattern in var.compartment_rules : can(regex("^[a-z][a-z0-9_]*$", name)) && name != "general" && pattern != "" && !can(regex("['\r\n]", pattern))])
    error_message = "compartment_rules needs at least one rule; names are lowercase identifiers other than general; patterns are nonempty without single quotes or newlines."
  }
}

variable "verified_tables" {
  description = "The same tables as created or discovered (module.otel_tables.otel_tables or module.trace_location.otel_tables). Unknown until they exist, which defers the column read on a first apply; asserted equal to var.tables."
  type        = map(string)
  nullable    = false
}

variable "lookup_table_ids" {
  description = "IDs of the identity_mapping and trace_access tables; orders the DDL after the tables exist."
  type        = list(string)
  default     = []
  nullable    = false
}
