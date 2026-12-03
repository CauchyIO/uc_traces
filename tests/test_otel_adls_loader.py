"""The ADLS OTLP/JSON loader, offline: decoding, row conversion, ledger rows and the SQL it submits.

Everything the loader computes is asserted here on real OTLP/JSON shapes. What no offline run can prove is
Spark itself: `SparkEntryPoint` drives the batch function through a recording stand-in, which pins the order and
the arguments of the calls (ledger first, explicit schemas, the batch's own session), not their execution.
"""
import base64
import datetime
import gzip
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import load_otel_adls as loader  # noqa: E402
import trace_contract as tc  # noqa: E402

PREFIX = "otel_traces.telemetry.agent"
LEDGER = "otel_traces.governance.trace_access"
NANOS = str(1767603600 * 10**9 + 123456789)
TRACE_ID, SPAN_ID = "a1" * 16, "b2" * 8
ORG = "org-example"


def kv(**attributes):
    wrap = lambda v: {"boolValue": v} if isinstance(v, bool) else {"intValue": str(v)} if isinstance(v, int) else {"stringValue": v}  # noqa: E731
    return [{"key": key.replace("__", "."), "value": wrap(value)} for key, value in attributes.items()]


def document(prompt="Summarize the plan", org=ORG, email="alice@example.com", trace_id=TRACE_ID):
    """One span with a trace ID, one log event without (it joins its session's derived trace), one sum metric."""
    resource = {"attributes": kv(service__name="claude-code", org__name="example")}
    scope = {"name": "claude-code", "version": "2.0.0"}
    author = {"user__email": email} if email else {}
    organization = {"organization__id": org} if org else {}
    return {
        "resourceSpans": [{"resource": resource, "schemaUrl": "resource-schema", "scopeSpans": [{"scope": scope, "schemaUrl": "span-schema", "spans": [{
            "traceId": trace_id, "spanId": SPAN_ID, "name": "claude_code.session", "kind": 1,
            "startTimeUnixNano": NANOS, "endTimeUnixNano": NANOS, "status": {"code": 1},
            "attributes": kv(session__id="session-span", gen_ai__usage__input_tokens=42, **author, **organization),
            "events": [{"timeUnixNano": NANOS, "name": "tool", "attributes": kv(tool_name="Read")}],
            "links": [{"traceId": "c3" * 16, "spanId": "d4" * 8, "attributes": kv(reason="resume")}],
        }]}]}],
        "resourceLogs": [{"resource": resource, "scopeLogs": [{"scope": scope, "logRecords": [{
            "timeUnixNano": NANOS, "observedTimeUnixNano": NANOS, "severityNumber": 9, "severityText": "INFO",
            "eventName": "claude_code.user_prompt", "body": {"stringValue": prompt},
            "attributes": kv(session__id="session-log", prompt=prompt, prompt_length=len(prompt), **author, **organization),
        }]}]}],
        "resourceMetrics": [{"resource": resource, "scopeMetrics": [{"scope": scope, "metrics": [{
            "name": "claude_code.token.usage", "unit": "tokens",
            "sum": {"aggregationTemporality": 1, "isMonotonic": True, "dataPoints": [{
                "startTimeUnixNano": NANOS, "timeUnixNano": NANOS, "asInt": "120", "attributes": kv(model="claude-opus-5-5")}]},
        }]}]}],
    }


def normalize(*docs, **options):
    return loader.normalize_otlp_documents(list(docs), PREFIX, **options)


def ledger(*docs, **options):
    return {row["session_key"]: row for row in normalize(*docs, **options)["trace_access"]}


class Decoding(unittest.TestCase):
    def test_plain_gzip_array_ndjson_and_empty(self):
        doc = json.dumps(document())
        self.assertEqual(len(loader.decode_otlp_documents(doc)), 1)
        self.assertEqual(len(loader.decode_otlp_documents(gzip.compress(doc.encode()))), 1)
        self.assertEqual(len(loader.decode_otlp_documents(f"[{doc}, {doc}]")), 2)
        self.assertEqual(len(loader.decode_otlp_documents(f"{doc}\n{doc}\n".encode())), 2)
        self.assertEqual(loader.decode_otlp_documents(b"  \n"), [])
        with self.assertRaises(ValueError):
            loader.decode_otlp_documents("{not json")

    def test_any_value_and_key_value_lists(self):
        nested = {"kvlistValue": {"values": [{"key": "n", "value": {"doubleValue": 1.5}}, {"key": "tags", "value": {"arrayValue": {"values": [{"stringValue": "a"}, {"boolValue": False}]}}}]}}
        self.assertEqual(loader.any_value(nested), {"n": 1.5, "tags": ["a", False]})
        self.assertEqual(loader.flatten_kv([{"key": "count", "value": {"intValue": "7"}}, {"value": {"stringValue": "keyless"}}]), {"count": 7})
        self.assertIsNone(loader.any_value({}))


class ColumnSpec(unittest.TestCase):
    def test_tables_equal_the_columns_modules_uc_otel_tables_declares(self):
        main_tf = (ROOT / "modules" / "uc_otel_tables" / "main.tf").read_text()
        declared = {kind: dict(re.findall(r'\{ name = "(\w+)", type = "([^"]+)" \}', block))
                    for kind, block in re.findall(r"\n    (spans|logs|metrics) = \{(.*?)\n    \}", main_tf, re.S)}
        self.assertEqual(loader.TABLES, declared)
        self.assertEqual({kind: list(columns) for kind, columns in loader.TABLES.items()}, {kind: list(columns) for kind, columns in declared.items()}, "same order")

    def test_types_parse_into_trees(self):
        self.assertEqual(loader.parse_type("bigint"), "bigint")
        self.assertEqual(loader.parse_type("array<struct<a:int,b:array<double>,c:struct<d:variant>>>"), [{"a": "int", "b": ["double"], "c": {"d": "variant"}}])
        self.assertEqual(loader.COLUMNS["metrics"]["histogram"]["exemplars"][0]["filtered_attributes"], "variant")


class Rows(unittest.TestCase):
    def setUp(self):
        self.rows = normalize(document(), allowed_org_ids={ORG})
        self.span, self.log, self.metric = (self.rows[kind][0] for kind in ("spans", "logs", "metrics"))

    def test_span_row(self):
        span = self.span
        self.assertEqual((span["trace_id"], span["span_id"], span["parent_span_id"]), (TRACE_ID, SPAN_ID, ""))
        self.assertEqual((span["kind"], span["status"]), ("SPAN_KIND_INTERNAL", {"message": "", "code": "STATUS_CODE_OK"}))
        self.assertEqual(json.loads(span["attributes"])["gen_ai.usage.input_tokens"], 42)
        self.assertEqual((span["service_name"], span["resource_schema_url"], span["span_schema_url"]), ("claude-code", "resource-schema", "span-schema"))
        self.assertEqual(json.loads(span["resource"]["attributes"]), {"org.name": "example", "service.name": "claude-code"})
        self.assertEqual(span["instrumentation_scope"], {"name": "claude-code", "version": "2.0.0", "attributes": "{}", "dropped_attributes_count": 0})
        self.assertEqual(span["events"], [{"time_unix_nano": int(NANOS), "name": "tool", "attributes": '{"tool_name": "Read"}', "dropped_attributes_count": 0}])
        self.assertEqual(span["links"][0], {"trace_id": "c3" * 16, "span_id": "d4" * 8, "trace_state": "", "attributes": '{"reason": "resume"}', "dropped_attributes_count": 0, "flags": 0})
        self.assertEqual((span["time"], span["date"]), ("2026-01-05T09:00:00.123456Z", "2026-01-05"))
        self.assertEqual(datetime.datetime.fromisoformat(span["time"].replace("Z", "+00:00")).timestamp(), int(NANOS) // 1000 / 10**6)

    def test_log_row_joins_the_trace_of_its_session(self):
        log = self.log
        self.assertEqual(log["trace_id"], tc.session_trace_id("session-log"))
        self.assertEqual((log["event_name"], log["severity_number"], log["severity_text"]), ("claude_code.user_prompt", "SEVERITY_NUMBER_INFO", "INFO"))
        self.assertEqual((json.loads(log["body"]), json.loads(log["attributes"])["prompt_length"]), ("Summarize the plan", 18))
        self.assertEqual(log["log_schema_url"], "")

    def test_metric_row_fills_exactly_the_column_of_its_kind(self):
        metric = self.metric
        self.assertEqual((metric["metric_type"], metric["name"], metric["unit"], metric["time_unix_nano"]), ("SUM", "claude_code.token.usage", "tokens", int(NANOS)))
        self.assertEqual(metric["sum"], {"value": 120.0, "exemplars": [], "attributes": '{"model": "claude-opus-5-5"}', "flags": 0,
                                         "aggregation_temporality": "AGGREGATION_TEMPORALITY_DELTA", "is_monotonic": True})
        self.assertEqual([metric[column] for column in ("gauge", "histogram", "exponential_histogram", "summary")], [None] * 4)

    def test_every_metric_kind_lands_in_its_own_column(self):
        point = {"timeUnixNano": NANOS, "attributes": kv(model="m")}
        exemplar = {"timeUnixNano": NANOS, "asDouble": 0.5, "traceId": TRACE_ID, "spanId": SPAN_ID, "filteredAttributes": kv(k="v")}
        kinds = {
            "gauge": ({"dataPoints": [{**point, "asDouble": 1.5, "exemplars": [exemplar]}]},
                      lambda p: (p["value"], p["exemplars"][0]["trace_id"], p["exemplars"][0]["filtered_attributes"]) == (1.5, TRACE_ID, '{"k": "v"}')),
            "histogram": ({"aggregationTemporality": 2, "dataPoints": [{**point, "count": "3", "sum": 6.5, "bucketCounts": ["1", "2"], "explicitBounds": [5], "min": 1, "max": 4}]},
                          lambda p: (p["count"], p["sum"], p["bucket_counts"], p["explicit_bounds"], p["min"], p["aggregation_temporality"]) == (3, 6.5, [1, 2], [5.0], 1.0, "AGGREGATION_TEMPORALITY_CUMULATIVE")),
            "exponentialHistogram": ({"aggregationTemporality": 1, "dataPoints": [{**point, "count": "4", "scale": 2, "zeroCount": "1", "positive": {"offset": 3, "bucketCounts": ["1", "2"]}, "zeroThreshold": 0.1}]},
                                     lambda p: (p["scale"], p["zero_count"], p["positive_bucket"], p["negative_bucket"], p["zero_threshold"]) == (2, 1, {"offset": 3, "bucket_counts": [1, 2]}, {"offset": 0, "bucket_counts": []}, 0.1)),
            "summary": ({"dataPoints": [{**point, "count": "2", "sum": 3.0, "quantileValues": [{"quantile": 0.5, "value": 1.25}]}]},
                        lambda p: (p["count"], p["quantile_values"]) == (2, [{"quantile": 0.5, "value": 1.25}])),
        }
        for key, (data, check) in kinds.items():
            doc = document()
            doc["resourceMetrics"][0]["scopeMetrics"][0]["metrics"] = [{"name": "m", key: data}]
            row = normalize(doc)["metrics"][0]
            column = loader.METRIC_KINDS[key]
            with self.subTest(kind=key):
                self.assertEqual(row["metric_type"], column.upper())
                self.assertTrue(check(row[column]), row[column])
                self.assertEqual([c for c in loader.METRIC_KINDS.values() if row[c] is not None], [column])

    def test_a_metric_without_exactly_one_data_kind_fails_loudly(self):
        for metric in ({"name": "empty"}, {"name": "two", "gauge": {}, "sum": {}}):
            doc = document()
            doc["resourceMetrics"][0]["scopeMetrics"][0]["metrics"] = [metric]
            with self.subTest(metric=metric["name"]), self.assertRaises(ValueError):
                normalize(doc)

    def test_ids_are_hex_whatever_the_exporter_sent(self):
        encoded = base64.b64encode(bytes.fromhex(TRACE_ID)).decode()
        self.assertEqual(normalize(document(trace_id=encoded))["spans"][0]["trace_id"], TRACE_ID)
        self.assertEqual(normalize(document(trace_id=TRACE_ID.upper()))["spans"][0]["trace_id"], TRACE_ID)
        for absent in ("0" * 32, "", "not-an-id", None):
            self.assertEqual(normalize(document(trace_id=absent))["spans"][0]["trace_id"], tc.session_trace_id("session-span"), absent)

    def test_record_and_trace_ids_follow_the_id_namespace(self):
        other = normalize(document(), id_namespace="another/v1")
        self.assertNotEqual(other["logs"][0]["trace_id"], self.log["trace_id"])
        self.assertNotEqual(other["spans"][0]["record_id"], self.span["record_id"])
        self.assertEqual(normalize(document())["spans"][0]["record_id"], self.span["record_id"], "replays are stable")
        self.assertEqual(len({row["record_id"] for kind in loader.TABLES for row in self.rows[kind]}), 3)

    def test_staged_rows_have_exactly_the_shape_of_their_staging_schema(self):
        """Walk every row against its type tree: this is what makes the explicit Spark schema hold."""
        def check(node, value, where):
            if isinstance(node, list):
                self.assertIsInstance(value, list, where)
                for item in value:
                    check(node[0], item, where)
            elif isinstance(node, dict):
                self.assertEqual(list(value), list(node), where)
                for name, child in node.items():
                    check(child, value[name], f"{where}.{name}")
            elif value is not None:
                expected = {"int": int, "bigint": int, "double": float, "boolean": bool}.get(node, str)
                self.assertIs(type(value), expected, where)
                if node == "variant":
                    json.loads(value)

        for kind, columns in loader.COLUMNS.items():
            for row in self.rows[kind]:
                self.assertEqual(list(row), list(columns), kind)
                for name, node in columns.items():
                    if isinstance(node, dict) and row[name] is None:
                        self.assertIn(name, loader.METRIC_KINDS.values(), "only an unused metric kind may be NULL")
                    else:
                        check(node, row[name], f"{kind}.{name}")


class Ledger(unittest.TestCase):
    def test_one_row_per_trace_with_owner_session_and_open_axes(self):
        rows = ledger(document(), allowed_org_ids={ORG})
        self.assertEqual(sorted(rows), ["session-log", "session-span"])
        self.assertEqual(rows["session-span"], {
            "destination_prefix": PREFIX, "otel_trace_id": TRACE_ID, "source_namespace": "claude_code", "source_author_key": "alice",
            "session_key": "session-span", "compartment": "general", "sensitivity": "ordinary", "release_state": "published"})
        self.assertEqual(rows["session-log"]["otel_trace_id"], tc.session_trace_id("session-log"))
        self.assertEqual(list(rows["session-log"]), list(tc.TRACE_ACCESS_COLUMNS))

    def test_compartment_comes_from_the_rules_and_only_for_the_trace_that_matched(self):
        rows = ledger(document(prompt="Inspect .env before deploying"))
        self.assertEqual((rows["session-log"]["compartment"], rows["session-span"]["compartment"]), ("secrets", "general"))
        self.assertEqual(ledger(document(prompt="scope:private notes"))["session-log"]["compartment"], "personal")
        custom = {"executive": r"(?i)board[\s_-]*pack"}
        self.assertEqual(ledger(document(prompt="Draft the board pack"), compartment_rules=custom)["session-log"]["compartment"], "executive")
        self.assertEqual(ledger(document(prompt="Inspect .env"), compartment_rules=custom)["session-log"]["compartment"], "general")

    def test_classifiers_read_decoded_content_never_the_otlp_envelope(self):
        doc = document()
        doc["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["events"][0]["attributes"] = kv(tool_result="read /repo/.env.production")
        self.assertEqual(ledger(doc)["session-span"]["compartment"], "secrets", "event attributes are content")
        envelope = {"probe": "^(?:key|value|stringValue|intValue|attributes|timeUnixNano)$"}
        self.assertEqual({row["compartment"] for row in normalize(document(), compartment_rules=envelope)["trace_access"]}, {"general"})

    def test_sensitivity_is_restricted_by_private_key_material(self):
        rows = ledger(document(prompt="-----BEGIN EXAMPLE PRIVATE KEY-----\nabc"))
        self.assertEqual((rows["session-log"]["sensitivity"], rows["session-log"]["compartment"]), ("restricted", "general"))
        self.assertEqual(rows["session-span"]["sensitivity"], "ordinary")

    def test_release_state_needs_an_owner_and_an_allowed_organization(self):
        state = lambda **kw: {row["release_state"] for row in normalize(document(**kw.pop("doc", {})), **kw)["trace_access"]}  # noqa: E731
        self.assertEqual(state(allowed_org_ids={ORG}), {"published"})
        self.assertEqual(state(), {"published"}, "no allowlist: any organization")
        self.assertEqual(state(doc={"org": "org-other"}, allowed_org_ids={ORG}), {"withheld"})
        self.assertEqual(state(doc={"org": None}, allowed_org_ids={ORG}), {"pending"}, "no organization seen yet")
        self.assertEqual(state(doc={"email": None}, allowed_org_ids={ORG}), {"pending"}, "no owner seen yet")
        self.assertEqual(state(doc={"email": None}), {"pending"})

    def test_an_unknown_owner_is_recorded_as_such_and_aliases_drop_the_domain(self):
        self.assertEqual({row["source_author_key"] for row in normalize(document(email=None))["trace_access"]}, {tc.UNKNOWN_AUTHOR})
        self.assertEqual({row["source_author_key"] for row in normalize(document(email="Carol.Example+x@example.com"))["trace_access"]}, {"carol.example-x"})

    def test_a_trace_split_over_documents_is_one_ledger_row(self):
        rows = normalize(document(prompt="plain"), document(prompt="cat ~/.ssh/config"))["trace_access"]
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["session_key"]: row["compartment"] for row in rows}, {"session-log": "secrets", "session-span": "general"})


class StagingSql(unittest.TestCase):
    def test_staging_schema_keeps_the_table_types_except_variant_timestamp_and_date(self):
        schema = loader.stage_schema(loader.COLUMNS["spans"])
        self.assertTrue(schema.startswith("`record_id` string, `time` string, `date` string, `service_name` string, `trace_id` string"))
        self.assertIn("`start_time_unix_nano` bigint", schema)
        self.assertIn("`events` array<struct<`time_unix_nano`:bigint,`name`:string,`attributes`:string,`dropped_attributes_count`:int>>", schema)
        self.assertIn("`status` struct<`message`:string,`code`:string>", schema)
        for kind, columns in loader.COLUMNS.items():
            self.assertNotRegex(loader.stage_schema(columns), r"variant|timestamp|date>|date,|:date", kind)

    def test_insert_lifts_only_what_staging_changed(self):
        sql = loader.insert_sql("spans", f"{PREFIX}_otel_spans", "_staged")
        self.assertTrue(sql.startswith(f"INSERT INTO {PREFIX}_otel_spans (`record_id`, `time`, `date`, "))
        self.assertTrue(sql.endswith("\nFROM _staged"))
        for fragment in (
            "CAST(`time` AS TIMESTAMP) AS `time`", "CAST(`date` AS DATE) AS `date`", "parse_json(`attributes`) AS `attributes`",
            "`status` AS `status`", "`flags` AS `flags`",
            "transform(`events`, x0 -> CASE WHEN x0 IS NOT NULL THEN named_struct('time_unix_nano', x0.`time_unix_nano`, 'name', x0.`name`, "
            "'attributes', parse_json(x0.`attributes`), 'dropped_attributes_count', x0.`dropped_attributes_count`) END) AS `events`",
            "CASE WHEN `resource` IS NOT NULL THEN named_struct('attributes', parse_json(`resource`.`attributes`), "
            "'dropped_attributes_count', `resource`.`dropped_attributes_count`) END AS `resource`",
        ):
            self.assertIn(fragment, sql)
        self.assertEqual(len(re.findall(r" AS `\w+`", sql)), len(loader.COLUMNS["spans"]))

    def test_a_null_metric_kind_stays_null_and_nested_variants_are_lifted(self):
        sql = loader.insert_sql("metrics", f"{PREFIX}_otel_metrics", "_staged")
        self.assertIn("CASE WHEN `gauge` IS NOT NULL THEN named_struct('value', `gauge`.`value`, 'exemplars', transform(`gauge`.`exemplars`, x0 -> ", sql)
        self.assertIn("'filtered_attributes', parse_json(x0.`filtered_attributes`)", sql)
        self.assertIn("'quantile_values', `summary`.`quantile_values`", sql, "a struct without a VARIANT passes through")
        self.assertIn("'positive_bucket', `exponential_histogram`.`positive_bucket`", sql)
        with self.assertRaises(ValueError):
            loader.insert_sql("metrics", "metrics; DROP TABLE x", "_staged")


class RecordingSession:
    """Stand-in for a SparkSession: records createDataFrame and sql calls, executes nothing."""

    def __init__(self):
        self.calls = []

    def createDataFrame(self, rows, schema):  # noqa: N802 (PySpark's name)
        session = self

        class Frame:
            def createOrReplaceTempView(self, view):  # noqa: N802
                session.calls.append(("stage", view, schema, len(rows)))
        return Frame()

    def sql(self, text):
        self.calls.append(("sql", text.split(" (")[0].split("\n")[0]))


class RecordingStream:
    """Stand-in for spark.readStream...writeStream: every builder call returns itself and keeps the batch function."""

    def __getattr__(self, name):
        if name == "writeStream":
            return self

        def call(*args, **kwargs):
            if name == "foreachBatch":
                self.batch_function = args[0]
            self.__dict__.setdefault("builder_calls", []).append((name, args, kwargs))
            return self
        return call


class SparkEntryPoint(unittest.TestCase):
    def run_batch(self, blobs):
        stream, session = RecordingStream(), RecordingSession()
        outer = type("OuterSession", (), {"readStream": stream})()  # no sql, no createDataFrame: using it would raise

        class Batch:
            sparkSession = session  # noqa: N815

            def select(self, column):
                return type("Selected", (), {"collect": lambda _: [{"content": blob} for blob in blobs]})()

        loader.ingest_adls_to_uc(outer, "abfss://telemetry@example.dfs.core.windows.net/otlp", "/checkpoints/otlp", PREFIX, LEDGER,
                                 allowed_org_ids={ORG})
        stream.batch_function(Batch(), 7)
        return stream, session

    def test_ledger_is_merged_before_any_row_is_appended_with_explicit_schemas(self):
        stream, session = self.run_batch([gzip.compress(json.dumps(document()).encode())])
        self.assertEqual([call[1] for call in session.calls if call[0] == "sql"], [
            f"MERGE INTO {LEDGER} AS dst", f"INSERT INTO {PREFIX}_otel_spans", f"INSERT INTO {PREFIX}_otel_logs", f"INSERT INTO {PREFIX}_otel_metrics"])
        staged = {call[1]: call for call in session.calls if call[0] == "stage"}
        self.assertEqual(sorted(staged), ["_otlp_logs_7", "_otlp_metrics_7", "_otlp_spans_7", "_otlp_trace_access_7"])
        self.assertEqual(staged["_otlp_trace_access_7"][2:], (", ".join(f"`{c}` string" for c in tc.TRACE_ACCESS_COLUMNS), 2))
        self.assertEqual(staged["_otlp_spans_7"][2], loader.stage_schema(loader.COLUMNS["spans"]))
        calls = {name: (args, kwargs) for name, args, kwargs in stream.builder_calls}
        self.assertEqual(calls["format"][0], ("cloudFiles",))
        self.assertEqual(calls["trigger"][1], {"availableNow": True})
        self.assertIn(("checkpointLocation", "/checkpoints/otlp"), [args for name, args, _ in stream.builder_calls if name == "option"])

    def test_an_empty_batch_writes_nothing(self):
        _, session = self.run_batch([b""])
        self.assertEqual(session.calls, [])

    def test_unqualified_targets_are_refused_before_the_stream_starts(self):
        for prefix, ledger_table in (("agent", LEDGER), (PREFIX, "trace_access")):
            with self.assertRaises(ValueError):
                loader.ingest_adls_to_uc(None, "src", "chk", prefix, ledger_table)


if __name__ == "__main__":
    unittest.main()
