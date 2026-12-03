# The three plain managed Delta tables of the Zerobus Ingest OTLP v2 schema: spans, logs and metrics.
# Zerobus writes them directly; until it is reachable, scripts/load_otel_adls.py does. The outputs have the
# shape of modules/uc_trace_location, so modules/uc_abac_policies governs either set of tables in place.

locals {
  prefix = "${var.catalog_name}.${var.schema_name}.${var.table_prefix}"

  required_properties = {
    "otel.schemaVersion"     = "v2"
    "delta.checkpointPolicy" = "classic"
  }

  table_properties = merge(var.extra_properties, local.required_properties)

  table_specs = {
    spans = {
      name         = "${var.table_prefix}_otel_spans"
      comment      = "Zerobus Ingest OTLP v2 spans table (plain managed Delta)."
      cluster_keys = ["time", "service_name", "trace_id"]
      columns = [
        { name = "record_id", type = "string" },
        { name = "time", type = "timestamp" },
        { name = "date", type = "date" },
        { name = "service_name", type = "string" },
        { name = "trace_id", type = "string" },
        { name = "span_id", type = "string" },
        { name = "trace_state", type = "string" },
        { name = "parent_span_id", type = "string" },
        { name = "flags", type = "int" },
        { name = "name", type = "string" },
        { name = "kind", type = "string" },
        { name = "start_time_unix_nano", type = "bigint" },
        { name = "end_time_unix_nano", type = "bigint" },
        { name = "attributes", type = "variant" },
        { name = "dropped_attributes_count", type = "int" },
        { name = "events", type = "array<struct<time_unix_nano:bigint,name:string,attributes:variant,dropped_attributes_count:int>>" },
        { name = "dropped_events_count", type = "int" },
        { name = "links", type = "array<struct<trace_id:string,span_id:string,trace_state:string,attributes:variant,dropped_attributes_count:int,flags:int>>" },
        { name = "dropped_links_count", type = "int" },
        { name = "status", type = "struct<message:string,code:string>" },
        { name = "resource", type = "struct<attributes:variant,dropped_attributes_count:int>" },
        { name = "resource_schema_url", type = "string" },
        { name = "instrumentation_scope", type = "struct<name:string,version:string,attributes:variant,dropped_attributes_count:int>" },
        { name = "span_schema_url", type = "string" },
      ]
    }

    logs = {
      name         = "${var.table_prefix}_otel_logs"
      comment      = "Zerobus Ingest OTLP v2 logs table (plain managed Delta)."
      cluster_keys = ["time", "service_name"]
      columns = [
        { name = "record_id", type = "string" },
        { name = "time", type = "timestamp" },
        { name = "date", type = "date" },
        { name = "service_name", type = "string" },
        { name = "event_name", type = "string" },
        { name = "trace_id", type = "string" },
        { name = "span_id", type = "string" },
        { name = "time_unix_nano", type = "bigint" },
        { name = "observed_time_unix_nano", type = "bigint" },
        { name = "severity_number", type = "string" },
        { name = "severity_text", type = "string" },
        { name = "body", type = "variant" },
        { name = "attributes", type = "variant" },
        { name = "dropped_attributes_count", type = "int" },
        { name = "flags", type = "int" },
        { name = "resource", type = "struct<attributes:variant,dropped_attributes_count:int>" },
        { name = "resource_schema_url", type = "string" },
        { name = "instrumentation_scope", type = "struct<name:string,version:string,attributes:variant,dropped_attributes_count:int>" },
        { name = "log_schema_url", type = "string" },
      ]
    }

    metrics = {
      name         = "${var.table_prefix}_otel_metrics"
      comment      = "Zerobus Ingest OTLP v2 metrics table (plain managed Delta)."
      cluster_keys = ["time", "service_name"]
      columns = [
        { name = "record_id", type = "string" },
        { name = "time", type = "timestamp" },
        { name = "date", type = "date" },
        { name = "service_name", type = "string" },
        { name = "start_time_unix_nano", type = "bigint" },
        { name = "time_unix_nano", type = "bigint" },
        { name = "name", type = "string" },
        { name = "description", type = "string" },
        { name = "unit", type = "string" },
        { name = "metric_type", type = "string" },
        { name = "gauge", type = "struct<value:double,exemplars:array<struct<time_unix_nano:bigint,value:double,span_id:string,trace_id:string,filtered_attributes:variant>>,attributes:variant,flags:int>" },
        { name = "sum", type = "struct<value:double,exemplars:array<struct<time_unix_nano:bigint,value:double,span_id:string,trace_id:string,filtered_attributes:variant>>,attributes:variant,flags:int,aggregation_temporality:string,is_monotonic:boolean>" },
        { name = "histogram", type = "struct<count:bigint,sum:double,bucket_counts:array<bigint>,explicit_bounds:array<double>,exemplars:array<struct<time_unix_nano:bigint,value:double,span_id:string,trace_id:string,filtered_attributes:variant>>,attributes:variant,flags:int,min:double,max:double,aggregation_temporality:string>" },
        { name = "exponential_histogram", type = "struct<attributes:variant,count:bigint,sum:double,scale:int,zero_count:bigint,positive_bucket:struct<offset:int,bucket_counts:array<bigint>>,negative_bucket:struct<offset:int,bucket_counts:array<bigint>>,flags:int,exemplars:array<struct<time_unix_nano:bigint,value:double,span_id:string,trace_id:string,filtered_attributes:variant>>,min:double,max:double,zero_threshold:double,aggregation_temporality:string>" },
        { name = "summary", type = "struct<count:bigint,sum:double,quantile_values:array<struct<quantile:double,value:double>>,attributes:variant,flags:int>" },
        { name = "metadata", type = "variant" },
        { name = "resource", type = "struct<attributes:variant,dropped_attributes_count:int>" },
        { name = "resource_schema_url", type = "string" },
        { name = "instrumentation_scope", type = "struct<name:string,version:string,attributes:variant,dropped_attributes_count:int>" },
        { name = "metric_schema_url", type = "string" },
      ]
    }
  }
}

resource "databricks_sql_table" "otel" {
  for_each = local.table_specs

  catalog_name       = var.catalog_name
  schema_name        = var.schema_name
  name               = each.value.name
  table_type         = "MANAGED"
  data_source_format = "DELTA"
  warehouse_id       = var.warehouse_id
  comment            = each.value.comment
  cluster_keys       = each.value.cluster_keys
  properties         = local.table_properties

  dynamic "column" {
    for_each = each.value.columns
    content {
      name = column.value.name
      type = column.value.type
    }
  }
}
