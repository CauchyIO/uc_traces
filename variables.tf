# Input variables. Values live in the gitignored terraform.tfvars; terraform.tfvars.example shows every one of
# them. None is a secret: principals, names and IDs only.

variable "databricks_profile" {
  description = "Optional Databricks CLI/provider profile. Null uses unified authentication from the environment (DATABRICKS_HOST plus OAuth/OIDC/SP settings)."
  type        = string
  default     = null

  validation {
    condition     = var.databricks_profile == null ? true : trimspace(var.databricks_profile) != ""
    error_message = "databricks_profile must be null or a nonempty profile name."
  }
}

variable "catalog_name" {
  description = "Unity Catalog catalog created and owned by this configuration."
  type        = string
  default     = "otel_traces"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.catalog_name))
    error_message = "catalog_name must be a lowercase identifier (letters, digits, underscores; starting with a letter)."
  }
}

variable "catalog_storage_root" {
  description = "Optional managed storage root for the catalog. Null uses the metastore default. Must be an authorized cloud storage URL."
  type        = string
  default     = null

  validation {
    condition     = var.catalog_storage_root == null ? true : can(regex("^(abfss|s3|gs)://", var.catalog_storage_root))
    error_message = "catalog_storage_root must be null or an abfss://, s3:// or gs:// URL."
  }
}

variable "schema_name" {
  description = "Telemetry schema: holds the three Zerobus OTLP v2 tables and is the scope of every ABAC policy."
  type        = string
  default     = "telemetry"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.schema_name))
    error_message = "schema_name must be a lowercase identifier."
  }
}

variable "governance_schema_name" {
  description = "Private governance schema: identity_mapping, trace_access and the policy functions. Never in the policy scope."
  type        = string
  default     = "governance"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.governance_schema_name)) && var.governance_schema_name != var.schema_name
    error_message = "governance_schema_name must be a lowercase identifier other than schema_name: a policy over the lookups the row filter reads would be a nested policy."
  }
}

variable "table_prefix" {
  description = "Table prefix: <catalog>.<schema>.<prefix>_otel_{spans,logs,metrics}."
  type        = string
  default     = "agent"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.table_prefix))
    error_message = "table_prefix must be a lowercase identifier."
  }
}

variable "sql_warehouse_id" {
  description = "Existing SQL warehouse (read by ID, never managed): creates the tables, runs the DDL and serves governed reads. Every reader needs CAN USE on it."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{16}$", var.sql_warehouse_id))
    error_message = "sql_warehouse_id must be a 16-character lowercase hex SQL warehouse ID."
  }
}

variable "source_namespace" {
  description = "Namespace of the identity-mapping and trace_access rows this deployment owns; the loader stamps the same value."
  type        = string
  default     = "claude_code"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_-]*$", var.source_namespace))
    error_message = "source_namespace must be lowercase letters, digits, hyphens and underscores."
  }
}

# --- Axis 1: audience --------------------------------------------------------------------------------------

variable "owner_principals" {
  description = "Owners: the alias a source recorded for its author (for an e-mail address, the part before the @) -> the account principal Unity Catalog evaluates with session_user()."
  type        = map(string)
  nullable    = false

  validation {
    condition     = length(var.owner_principals) > 0 && alltrue([for alias, principal in var.owner_principals : can(regex("^[a-z0-9][a-z0-9._-]*$", alias)) && can(regex("^[^`'\"\\\\\\s]+$", principal))])
    error_message = "owner_principals needs at least one alias; aliases are lowercase (letters, digits, . _ -); principals are nonempty without whitespace, quotes, backticks or backslashes."
  }

  validation {
    condition     = length(distinct([for p in values(var.owner_principals) : lower(p)])) == length(var.owner_principals)
    error_message = "Each account principal may appear once: two aliases mapping to one principal make ownership ambiguous."
  }
}

variable "coach_group" {
  description = "Coaches: account group that reads every owner's general, ordinary, published traces with payloads masked."
  type        = string
  default     = "trace_coach"
  nullable    = false

  validation {
    condition     = can(regex("^[^`'\"\\\\\\r\\n]+$", var.coach_group)) && trimspace(var.coach_group) != ""
    error_message = "coach_group must be a nonempty group name without quotes, backticks, backslashes or newlines."
  }
}

variable "admin_group" {
  description = "Admins: account group that reads every trace unmasked, plus the grant-only tables. A data-reader group, not a deployer."
  type        = string
  default     = "trace_admin"
  nullable    = false

  validation {
    condition     = can(regex("^[^`'\"\\\\\\r\\n]+$", var.admin_group)) && trimspace(var.admin_group) != "" && lower(var.admin_group) != lower(var.coach_group)
    error_message = "admin_group must be a nonempty group name without quotes, backticks, backslashes or newlines, and differ from coach_group."
  }
}

variable "ingest_principal" {
  description = "Ingest: the trusted loader or Zerobus principal, the only identity exempt from the policies. A service principal application ID (GUID), a user e-mail or a group name."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[^`'\"\\\\\\s]+$", var.ingest_principal))
    error_message = "ingest_principal must be nonempty without whitespace, quotes, backticks or backslashes."
  }

  validation {
    condition     = !contains([for p in concat(values(var.owner_principals), [var.coach_group, var.admin_group]) : lower(p)], lower(var.ingest_principal))
    error_message = "ingest_principal must not be an owner, the coach group or the admin group: the policy exemption would hand that reader raw data."
  }
}

# --- Axes 2 and 3: compartments and payload classes -----------------------------------------------------------

variable "compartment_rules" {
  description = "Restricted compartment -> regular expression that assigns it. Null uses the generic defaults in modules/uc_abac_policies/compartments.json (personal, secrets); a map replaces them."
  type        = map(string)
  default     = null
}

variable "coverage_profile" {
  description = "Built-in coverage profile: claude_code (native Claude Code OpenTelemetry) or mlflow (MLflow span attributes)."
  type        = string
  default     = "claude_code"
  nullable    = false
}

variable "coverage_file" {
  description = "Optional custom coverage profile (JSON, same shape as modules/uc_abac_policies/coverage.json). Overrides coverage_profile."
  type        = string
  default     = null
}

variable "tag_namespace" {
  description = "Prefix of the three account-level governed tag keys and of the policy names; keeps this deployment's tags apart from others in the account."
  type        = string
  default     = "uc_traces"
  nullable    = false
}

variable "manage_tag_policies" {
  description = "Create the governed tag definitions. false adopts existing definitions with the same keys and values."
  type        = bool
  default     = true
  nullable    = false
}

variable "force_destroy" {
  description = "Permit recursive deletion of the catalog and both schemas, tables included. Keep false for anything holding traces."
  type        = bool
  default     = false
  nullable    = false
}
