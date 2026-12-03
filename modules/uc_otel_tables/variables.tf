variable "catalog_name" {
  description = "Unity Catalog catalog that owns the telemetry schema."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.catalog_name))
    error_message = "catalog_name must be a lowercase identifier."
  }
}

variable "schema_name" {
  description = "Telemetry schema where the Zerobus OTel v2 tables live."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.schema_name))
    error_message = "schema_name must be a lowercase identifier."
  }
}

variable "table_prefix" {
  description = "Prefix for <table_prefix>_otel_{spans,logs,metrics}."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]*$", var.table_prefix))
    error_message = "table_prefix must be a lowercase identifier."
  }
}

variable "warehouse_id" {
  description = "SQL warehouse used to create the managed Delta tables."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{16}$", var.warehouse_id))
    error_message = "warehouse_id must be a 16-character lowercase hex SQL warehouse ID."
  }
}

variable "extra_properties" {
  description = "Optional extra Delta table properties merged beneath the required Zerobus OTel v2 properties."
  type        = map(string)
  default     = {}
  nullable    = false
}
