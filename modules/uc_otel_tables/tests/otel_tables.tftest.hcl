# Plans modules/uc_otel_tables with a mock Databricks provider to validate the exact
# Zerobus OTLP v2 table definitions, required properties and output shapes.

variables {
  catalog_name = "otel_traces"
  schema_name  = "telemetry"
  table_prefix = "agent"
  warehouse_id = "0123456789abcdef"
}

mock_provider "databricks" {}

run "creates_three_zerobus_v2_managed_tables" {
  command = plan

  assert {
    condition     = toset(keys(databricks_sql_table.otel)) == toset(["spans", "logs", "metrics"])
    error_message = "Must declare exactly spans, logs and metrics."
  }
  assert {
    condition     = alltrue([for t in databricks_sql_table.otel : t.table_type == "MANAGED" && t.data_source_format == "DELTA"])
    error_message = "All three tables must be plain managed Delta tables."
  }
  assert {
    condition     = alltrue([for t in databricks_sql_table.otel : t.properties["otel.schemaVersion"] == "v2" && t.properties["delta.checkpointPolicy"] == "classic"])
    error_message = "All three tables must set Zerobus v2 required properties."
  }
  assert {
    condition     = length(databricks_sql_table.otel["spans"].column) == 24 && length(databricks_sql_table.otel["logs"].column) == 19 && length(databricks_sql_table.otel["metrics"].column) == 20
    error_message = "Column counts must match the Zerobus OTLP v2 contract."
  }
  assert {
    condition     = output.prefix == "otel_traces.telemetry.agent" && output.expected_tables.spans == "otel_traces.telemetry.agent_otel_spans" && output.expected_tables.logs == "otel_traces.telemetry.agent_otel_logs" && output.expected_tables.metrics == "otel_traces.telemetry.agent_otel_metrics"
    error_message = "Output names must match the <catalog>.<schema>.<prefix>_otel_<kind> contract."
  }
}

run "required_properties_cannot_be_overridden" {
  command = plan

  variables {
    extra_properties = {
      "otel.schemaVersion"           = "v1"
      "delta.enableVariantShredding" = "true"
    }
  }

  assert {
    condition     = databricks_sql_table.otel["spans"].properties["otel.schemaVersion"] == "v2" && databricks_sql_table.otel["spans"].properties["delta.enableVariantShredding"] == "true"
    error_message = "Required Zerobus properties must win over extra_properties while preserving extra keys."
  }
}
