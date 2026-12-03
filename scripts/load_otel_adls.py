#!/usr/bin/env python3
"""Load OTLP/JSON batches from object storage (for example ADLS) into the Zerobus OTLP v2 tables.

A temporary bridge for deployments where an OpenTelemetry Collector writes gzipped OTLP/JSON to cloud
storage because Zerobus Ingest is not reachable yet. Remove it once Zerobus writes the tables directly: the
tables and the ABAC policies stay untouched.

One column spec, TABLES, drives everything: how an OTLP/JSON record becomes a row, the schema that row is
staged with, and the INSERT that lifts it into the table. That, and the governance.trace_access row of every
trace (rules in trace_contract.py), is plain Python and runs offline. The Spark entry point at the bottom
only moves rows; it infers no schema and never touches the SparkContext, so it runs on Serverless.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import gzip
import json
import re
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent if "__file__" in globals() else Path.cwd()
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import trace_contract as tc  # noqa: E402

# --- The Zerobus OTLP v2 columns, exactly as modules/uc_otel_tables declares them (a test pins the two) ---

RESOURCE = "struct<attributes:variant,dropped_attributes_count:int>"
SCOPE = "struct<name:string,version:string,attributes:variant,dropped_attributes_count:int>"
EXEMPLARS = "array<struct<time_unix_nano:bigint,value:double,span_id:string,trace_id:string,filtered_attributes:variant>>"
BUCKETS = "struct<offset:int,bucket_counts:array<bigint>>"

TABLES = {
    "spans": {
        "record_id": "string", "time": "timestamp", "date": "date", "service_name": "string",
        "trace_id": "string", "span_id": "string", "trace_state": "string", "parent_span_id": "string",
        "flags": "int", "name": "string", "kind": "string",
        "start_time_unix_nano": "bigint", "end_time_unix_nano": "bigint",
        "attributes": "variant", "dropped_attributes_count": "int",
        "events": "array<struct<time_unix_nano:bigint,name:string,attributes:variant,dropped_attributes_count:int>>",
        "dropped_events_count": "int",
        "links": "array<struct<trace_id:string,span_id:string,trace_state:string,attributes:variant,dropped_attributes_count:int,flags:int>>",
        "dropped_links_count": "int", "status": "struct<message:string,code:string>",
        "resource": RESOURCE, "resource_schema_url": "string",
        "instrumentation_scope": SCOPE, "span_schema_url": "string",
    },
    "logs": {
        "record_id": "string", "time": "timestamp", "date": "date", "service_name": "string",
        "event_name": "string", "trace_id": "string", "span_id": "string",
        "time_unix_nano": "bigint", "observed_time_unix_nano": "bigint",
        "severity_number": "string", "severity_text": "string", "body": "variant",
        "attributes": "variant", "dropped_attributes_count": "int", "flags": "int",
        "resource": RESOURCE, "resource_schema_url": "string",
        "instrumentation_scope": SCOPE, "log_schema_url": "string",
    },
    "metrics": {
        "record_id": "string", "time": "timestamp", "date": "date", "service_name": "string",
        "start_time_unix_nano": "bigint", "time_unix_nano": "bigint",
        "name": "string", "description": "string", "unit": "string", "metric_type": "string",
        "gauge": f"struct<value:double,exemplars:{EXEMPLARS},attributes:variant,flags:int>",
        "sum": f"struct<value:double,exemplars:{EXEMPLARS},attributes:variant,flags:int,aggregation_temporality:string,is_monotonic:boolean>",
        "histogram": f"struct<count:bigint,sum:double,bucket_counts:array<bigint>,explicit_bounds:array<double>,exemplars:{EXEMPLARS},attributes:variant,flags:int,min:double,max:double,aggregation_temporality:string>",
        "exponential_histogram": f"struct<attributes:variant,count:bigint,sum:double,scale:int,zero_count:bigint,positive_bucket:{BUCKETS},negative_bucket:{BUCKETS},flags:int,exemplars:{EXEMPLARS},min:double,max:double,zero_threshold:double,aggregation_temporality:string>",
        "summary": "struct<count:bigint,sum:double,quantile_values:array<struct<quantile:double,value:double>>,attributes:variant,flags:int>",
        "metadata": "variant", "resource": RESOURCE, "resource_schema_url": "string",
        "instrumentation_scope": SCOPE, "metric_schema_url": "string",
    },
}


def parse_type(ddl: str):
    """A DDL type as a tree: `array<T>` is [T], `struct<a:T,...>` is {"a": T, ...}, anything else its name."""
    if ddl.startswith("array<"):
        return [parse_type(ddl[6:-1])]
    if not ddl.startswith("struct<"):
        return ddl
    fields, depth, start, body = {}, 0, 0, ddl[7:-1] + ","
    for i, char in enumerate(body):
        depth += (char == "<") - (char == ">")
        if char == "," and depth == 0:
            name, _, child = body[start:i].partition(":")
            fields[name], start = parse_type(child), i + 1
    return fields


COLUMNS = {kind: {name: parse_type(ddl) for name, ddl in columns.items()} for kind, columns in TABLES.items()}

# --- OTLP/JSON -> rows. A row holds every column in its staged form: VARIANT as JSON text, TIMESTAMP and
# --- DATE as ISO strings, everything else as the value itself.

# OTLP/JSON sends enums as numbers (or already as names); Zerobus stores the proto enum name.
ENUMS = {
    "kind": ("SPAN_KIND_", ("UNSPECIFIED", "INTERNAL", "SERVER", "CLIENT", "PRODUCER", "CONSUMER")),
    "code": ("STATUS_CODE_", ("UNSET", "OK", "ERROR")),
    "aggregation_temporality": ("AGGREGATION_TEMPORALITY_", ("UNSPECIFIED", "DELTA", "CUMULATIVE")),
    "severity_number": ("SEVERITY_NUMBER_", ("UNSPECIFIED", *(
        f"{level}{step}" for level in ("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL") for step in ("", "2", "3", "4")))),
}
ID_HEX_LENGTH = {"trace_id": 32, "span_id": 16, "parent_span_id": 16}
# An OTLP/JSON key is the camelCase of its column, except for these.
SOURCE_KEY = {"positive_bucket": "positive", "negative_bucket": "negative"}
ENVELOPES = {  # kind -> (resource list, scope list, record list, column of the scope's schema URL)
    "spans": ("resourceSpans", "scopeSpans", "spans", "span_schema_url"),
    "logs": ("resourceLogs", "scopeLogs", "logRecords", "log_schema_url"),
    "metrics": ("resourceMetrics", "scopeMetrics", "metrics", "metric_schema_url"),
}
METRIC_KINDS = {"gauge": "gauge", "sum": "sum", "histogram": "histogram",
                "exponentialHistogram": "exponential_histogram", "summary": "summary"}
AUTHOR_KEYS = ("user.email", "enduser.id", "user.id", "user.account_uuid")


def decode_otlp_documents(raw: bytes | str) -> list[dict]:
    """Plain or gzipped OTLP/JSON: one document, a JSON array of documents, or one document per line."""
    if isinstance(raw, bytes):
        raw = (gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw).decode("utf-8")
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return parsed if isinstance(parsed, list) else [parsed]


ANY_VALUE = {  # member of an OTLP AnyValue -> the plain value it wraps
    "stringValue": lambda v: v, "boolValue": bool, "intValue": int, "doubleValue": float, "bytesValue": str,
    "arrayValue": lambda v: [any_value(item) for item in (v or {}).get("values", [])],
    "kvlistValue": lambda v: flatten_kv((v or {}).get("values", [])),
}


def any_value(value):
    if not isinstance(value, dict):
        return value
    return next((unwrap(value[member]) for member, unwrap in ANY_VALUE.items() if member in value), None)


def flatten_kv(items) -> dict:
    """An OTLP KeyValue list as the flat object Zerobus stores in a VARIANT."""
    return {str(item["key"]): any_value(item.get("value")) for item in items or [] if item.get("key") is not None}


def _as_int(value) -> int:
    return 0 if value in (None, "") else int(value)


def _enum(value, prefix: str, names: tuple) -> str:
    if isinstance(value, str) and value and not value.isdigit():
        return value
    number = _as_int(value)
    return prefix + names[number if 0 <= number < len(names) else 0]


def _hex_id(value, length: int) -> str:
    """A trace or span ID as lowercase hex, from hex or base64; empty when absent or all zeros."""
    if not isinstance(value, str) or not value:
        return ""
    hexed = value.strip().lower()
    if len(hexed) != length or re.search("[^0-9a-f]", hexed):
        try:
            hexed = base64.b64decode(value, validate=True).hex()
        except ValueError:
            return ""
    return hexed if len(hexed) == length and hexed.strip("0") else ""


def _source(record: dict, field: str):
    """The OTLP/JSON value behind one column or struct field."""
    if field == "value":  # number data points and exemplars say asDouble or asInt
        return record.get("asDouble", record.get("asInt", record.get("value")))
    head, *rest = SOURCE_KEY.get(field, field).split("_")
    return record.get(head + "".join(part.title() for part in rest))


def convert(node, value, field: str = ""):
    """One OTLP/JSON value in the staged form of a Zerobus v2 type; `field` selects the ID and enum rules."""
    if isinstance(node, list):
        return [convert(node[0], item, field) for item in value or []]
    if isinstance(node, dict):
        return {name: convert(child, _source(value or {}, name), name) for name, child in node.items()}
    if node == "variant":  # a KeyValue list everywhere, except a log body, which is one AnyValue
        return json.dumps(any_value(value) if field == "body" else flatten_kv(value), sort_keys=True)
    if field in ID_HEX_LENGTH:
        return _hex_id(value, ID_HEX_LENGTH[field])
    if field in ENUMS:
        return _enum(value, *ENUMS[field])
    if node in ("int", "bigint"):
        return _as_int(value)
    if node == "double":
        return None if value in (None, "") else float(value)
    if node == "boolean":
        return bool(value)
    return (value or "") if node == "string" else None  # TIMESTAMP and DATE are derived, never copied


def _clock(nanos: int) -> dict:
    """The `time` and `date` columns of a Unix-nanosecond reading (UTC); both NULL when it is absent."""
    if not nanos:
        return {"time": None, "date": None}
    seconds, rest = divmod(nanos, 10**9)
    moment = datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc).replace(microsecond=rest // 1000)
    return {"time": moment.isoformat().replace("+00:00", "Z"), "date": moment.date().isoformat()}


def _records(doc: dict, kind: str):
    """Every record of one signal, with the columns OTLP keeps outside it and its resource attributes."""
    resource_key, scope_key, record_key, schema_url_column = ENVELOPES[kind]
    for block in doc.get(resource_key) or []:
        resource_attributes = flatten_kv((block.get("resource") or {}).get("attributes"))
        for scope_block in block.get(scope_key) or []:
            origin = {
                "service_name": str(resource_attributes.get("service.name") or "unknown_service"),
                "resource": convert(COLUMNS[kind]["resource"], block.get("resource")),
                "resource_schema_url": block.get("schemaUrl") or "",
                "instrumentation_scope": convert(COLUMNS[kind]["instrumentation_scope"], scope_block.get("scope")),
                schema_url_column: scope_block.get("schemaUrl") or "",
            }
            for record in scope_block.get(record_key) or []:
                yield record, origin, resource_attributes


def _metric_rows(metric: dict, origin: dict, namespace: str):
    """One row per data point: the point fills the one column of its kind, the other four stay NULL."""
    present = [key for key in METRIC_KINDS if key in metric]
    if len(present) != 1:
        raise ValueError(f"metric {metric.get('name')!r} must carry exactly one data kind, found {present}")
    column, data = METRIC_KINDS[present[0]], metric[present[0]] or {}
    for point in data.get("dataPoints") or []:
        # aggregationTemporality and isMonotonic sit beside the data points; the row wants them inside.
        payload = convert(COLUMNS["metrics"][column], {**data, **point})
        start, at = _as_int(point.get("startTimeUnixNano")), _as_int(point.get("timeUnixNano"))
        row = {**convert(COLUMNS["metrics"], metric), **origin, **_clock(at or start), **dict.fromkeys(METRIC_KINDS.values()),
               "start_time_unix_nano": start, "time_unix_nano": at, "metric_type": column.upper(), column: payload}
        row["record_id"] = tc.stable_hex("metric", row["service_name"], row["name"], column, start, at,
                                         json.dumps(payload, sort_keys=True), length=64, namespace=namespace)
        yield row


def _strings(value):
    """Every string in a decoded payload, mapping keys included: what the classifiers read."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _author_alias(*attribute_sets: dict) -> str | None:
    """The identity_mapping alias of whoever produced a record: the first author attribute, e-mail domain dropped."""
    for key in AUTHOR_KEYS:
        for attributes in attribute_sets:
            raw = attributes.get(key)
            alias = re.sub(r"[^a-z0-9._-]+", "-", raw.strip().lower().split("@")[0]).strip("._-") if isinstance(raw, str) else ""
            if alias:
                return alias
    return None


def normalize_otlp_documents(docs: list[dict], destination_prefix: str, source_namespace: str = "claude_code",
                             allowed_org_ids: set[str] | None = None, compartment_rules: dict | None = None,
                             id_namespace: str = tc.ID_NAMESPACE) -> dict[str, list[dict]]:
    """Rows for spans, logs and metrics, plus one trace_access row per trace seen in these documents."""
    tc.check_qualified(destination_prefix)
    rules = tc.compile_compartment_rules(compartment_rules)
    rows, traces = {kind: [] for kind in TABLES}, {}

    def trace_of(record: dict, attributes: dict, resource_attributes: dict, payloads: list) -> str:
        """The record's trace ID (derived from its session when it has none), noting what the ledger needs."""
        session = attributes.get("session.id") or resource_attributes.get("session.id")
        trace_id = _hex_id(record.get("traceId"), 32) or (tc.session_trace_id(str(session), id_namespace) if session else "")
        if trace_id:
            seen = traces.setdefault(trace_id, {"session": None, "author": None, "orgs": set(), "texts": []})
            seen["session"] = seen["session"] or (str(session) if session else None)
            seen["author"] = seen["author"] or _author_alias(attributes, resource_attributes)
            seen["orgs"] |= {str(a["organization.id"]) for a in (attributes, resource_attributes) if a.get("organization.id")}
            seen["texts"] += _strings(payloads)
        return trace_id

    for doc in docs:
        for span, origin, resource_attributes in _records(doc, "spans"):
            attributes = flatten_kv(span.get("attributes"))
            events = [[event.get("name"), flatten_kv(event.get("attributes"))] for event in span.get("events") or []]
            row = {**convert(COLUMNS["spans"], span), **origin}
            row["trace_id"] = trace_of(span, attributes, resource_attributes,
                                       [row["name"], attributes, row["status"]["message"], events])
            row.update(_clock(row["start_time_unix_nano"] or row["end_time_unix_nano"]))
            row["record_id"] = tc.stable_hex("span", row["trace_id"], row["span_id"], row["start_time_unix_nano"],
                                             row["name"], length=64, namespace=id_namespace)
            rows["spans"].append(row)
        for log, origin, resource_attributes in _records(doc, "logs"):
            attributes, body = flatten_kv(log.get("attributes")), any_value(log.get("body"))
            row = {**convert(COLUMNS["logs"], log), **origin}
            row["event_name"] = row["event_name"] or str(attributes.get("event.name") or "")
            row["trace_id"] = trace_of(log, attributes, resource_attributes, [row["event_name"], body, attributes])
            row.update(_clock(row["time_unix_nano"] or row["observed_time_unix_nano"]))
            row["record_id"] = tc.stable_hex("log", row["trace_id"], row["span_id"], row["time_unix_nano"],
                                             row["observed_time_unix_nano"], row["event_name"], row["body"],
                                             length=64, namespace=id_namespace)
            rows["logs"].append(row)
        for metric, origin, _ in _records(doc, "metrics"):
            rows["metrics"] += _metric_rows(metric, origin, id_namespace)

    rows["trace_access"] = [{
        "destination_prefix": destination_prefix,
        "otel_trace_id": trace_id,
        "source_namespace": source_namespace,
        "source_author_key": seen["author"] or tc.UNKNOWN_AUTHOR,
        "session_key": seen["session"] or trace_id,
        "compartment": tc.classify_compartment(seen["texts"], rules),
        "sensitivity": tc.classify_sensitivity(seen["texts"]),
        "release_state": _release_state(seen, allowed_org_ids),
    } for trace_id, seen in sorted(traces.items())]
    return rows


def _release_state(seen: dict, allowed_org_ids: set[str] | None) -> str:
    """Withheld on evidence of a foreign organization; published once owner and organization are known."""
    if allowed_org_ids is None:
        return tc.RELEASE_PUBLISHED if seen["author"] else tc.RELEASE_PENDING
    if seen["orgs"] - allowed_org_ids:
        return tc.RELEASE_WITHHELD
    return tc.RELEASE_PUBLISHED if seen["author"] and seen["orgs"] else tc.RELEASE_PENDING


# --- Staged rows -> tables: the schema rows are loaded with, and the INSERT that lifts them ---------------

def _staged(node) -> str:
    if isinstance(node, list):
        return f"array<{_staged(node[0])}>"
    if isinstance(node, dict):
        return "struct<" + ",".join(f"`{name}`:{_staged(child)}" for name, child in node.items()) + ">"
    return "string" if node in ("variant", "timestamp", "date") else node


def stage_schema(columns: dict) -> str:
    """The explicit DDL schema of staged rows: the table's own types, with VARIANT, TIMESTAMP and DATE as STRING."""
    return ", ".join(f"`{name}` {_staged(node)}" for name, node in columns.items())


def _has_variant(node) -> bool:
    if isinstance(node, dict):
        return any(map(_has_variant, node.values()))
    return _has_variant(node[0]) if isinstance(node, list) else node == "variant"


def _lift(node, ref: str, depth: int = 0) -> str:
    """SQL that turns the staged value at `ref` into its table type; a NULL struct stays NULL."""
    if node == "variant":
        return f"parse_json({ref})"
    if node in ("timestamp", "date"):
        return f"CAST({ref} AS {node.upper()})"
    if not _has_variant(node):
        return ref
    if isinstance(node, list):
        return f"transform({ref}, x{depth} -> {_lift(node[0], f'x{depth}', depth + 1)})"
    fields = ", ".join(f"'{name}', {_lift(child, f'{ref}.`{name}`', depth)}" for name, child in node.items())
    return f"CASE WHEN {ref} IS NOT NULL THEN named_struct({fields}) END"


def insert_sql(kind: str, table: str, staged: str) -> str:
    """Append the staged rows of one signal to its table, column by column and by name."""
    columns = COLUMNS[kind]
    select = ",\n  ".join(f"{_lift(node, f'`{name}`')} AS `{name}`" for name, node in columns.items())
    return (f"INSERT INTO {tc.check_qualified(table)} ({', '.join(f'`{name}`' for name in columns)})\n"
            f"SELECT\n  {select}\nFROM {staged}")


# --- Databricks entry point: the only part that needs Spark ----------------------------------------------

def ingest_adls_to_uc(spark, source_path: str, checkpoint_path: str, destination_prefix: str,
                      trace_access_table: str, **options):
    """Drain every new OTLP/JSON blob under `source_path` into the tables and the ledger, then stop."""
    tables = {kind: f"{tc.check_qualified(destination_prefix)}_otel_{kind}" for kind in TABLES}
    tc.check_qualified(trace_access_table)
    ledger_schema = ", ".join(f"`{column}` string" for column in tc.TRACE_ACCESS_COLUMNS)

    def write_batch(batch, batch_id: int):
        # Under Spark Connect (Serverless) this function runs away from the driver: the session comes from
        # the batch, never from the enclosing scope.
        session = batch.sparkSession
        docs = [doc for row in batch.select("content").collect() for doc in decode_otlp_documents(bytes(row["content"]))]
        rows = normalize_otlp_documents(docs, destination_prefix, **options)

        def stage(name: str, schema: str) -> str:
            view = f"_otlp_{name}_{batch_id}"
            session.createDataFrame(rows[name], schema=schema).createOrReplaceTempView(view)
            return view

        # The ledger goes first: a restriction lands before the rows it restricts, and a row whose trace has
        # no ledger entry yet is invisible to every non-admin.
        if rows["trace_access"]:
            session.sql(tc.merge_access_sql(trace_access_table, stage("trace_access", ledger_schema)))
        for kind, columns in COLUMNS.items():
            if rows[kind]:
                session.sql(insert_sql(kind, tables[kind], stage(kind, stage_schema(columns))))

    return (
        spark.readStream.format("cloudFiles")
        .option("cloudFiles.format", "binaryFile")
        .option("recursiveFileLookup", "true")
        .load(source_path)
        .writeStream.foreachBatch(write_batch)
        .option("checkpointLocation", checkpoint_path)
        .trigger(availableNow=True)
        .start()
        .awaitTermination()
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="Load OTLP/JSON batches from cloud storage into Zerobus OTLP v2 tables.")
    parser.add_argument("--source-path", required=True, help="cloud storage prefix the collector writes to")
    parser.add_argument("--checkpoint-path", required=True, help="Auto Loader checkpoint location")
    parser.add_argument("--destination-prefix", required=True, help="<catalog>.<schema>.<table_prefix>")
    parser.add_argument("--trace-access-table", required=True, help="<catalog>.<governance_schema>.trace_access")
    parser.add_argument("--source-namespace", default="claude_code", help="namespace of the owner aliases")
    parser.add_argument("--allowed-org-id", action="append", help="organization.id that may be published (repeatable); omit to accept any")
    parser.add_argument("--compartment-rules", type=json.loads, help="JSON object: restricted compartment -> regular expression")
    parser.add_argument("--id-namespace", default=tc.ID_NAMESPACE, help="namespace of the derived trace and record IDs")
    args = parser.parse_args(argv)

    from pyspark.sql import SparkSession  # noqa: PLC0415

    ingest_adls_to_uc(
        SparkSession.builder.getOrCreate(), args.source_path, args.checkpoint_path, args.destination_prefix,
        args.trace_access_table, source_namespace=args.source_namespace, compartment_rules=args.compartment_rules,
        allowed_org_ids=set(args.allowed_org_id) if args.allowed_org_id else None, id_namespace=args.id_namespace)
    return 0


if __name__ == "__main__":
    rc = main()
    if rc:
        sys.exit(rc)
