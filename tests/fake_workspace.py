"""In-process stand-ins for the workspace endpoints the helpers call. Test support only.

These are fakes, labeled as such: they implement the request/response shapes of the pinned clients
(MLflow 3.17.1 V5 trace locations, Unity Catalog tables/functions/policies, Statement Execution) so the
production helpers run end to end offline. They prove wiring, protocol and state handling; whether Unity
Catalog then enforces the policies can only be measured against a live workspace.

`FakeWorkspace` also backs a stub `databricks` executable (see `write_stub_cli`) so the real CLI code path,
and real Terraform runs, exercise the same behavior through argv and exit codes.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse


class FakeHttpError(Exception):
    def __init__(self, status, code, message="FAKE_SERVER_DETAIL_SENTINEL"):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class FakeTimeout(Exception):
    """The CLI call timed out; `applied` says whether the server had already acted."""


TAG_DEST = "mlflow.experiment.databricksTraceDestinationPath"
TAG_DEST_ID = "mlflow.experiment.databricksTelemetryDestinationId"
TAG_TABLES = {"spans": "mlflow.experiment.databricksTraceSpanStorageTable",
              "logs": "mlflow.experiment.databricksTraceLogStorageTable",
              "annotations": "mlflow.experiment.databricksTraceAnnotationsTable"}


class FakeWorkspace:
    """MLflow experiments, V5 trace locations and UC table metadata."""

    def __init__(self, host="https://example.invalid", state=None):
        self.state = state or {"host": host, "experiments": {"4242": {"tags": {}, "traces": 0}}, "locations": {},
                               "tables": {}, "faults": {}, "writes": [], "calls": []}

    # persistence for the stub CLI -------------------------------------------------------------
    @classmethod
    def load(cls, path):
        return cls(state=json.loads(Path(path).read_text()))

    def save(self, path):
        Path(path).write_text(json.dumps(self.state, indent=1, sort_keys=True))

    @property
    def writes(self):
        return self.state["writes"]

    def fault(self, op, behavior, times=1):
        self.state["faults"].setdefault(op, []).extend([behavior] * times)

    def _take_fault(self, op):
        queue = self.state["faults"].get(op) or []
        return queue.pop(0) if queue else None

    def host(self):
        return self.state["host"]

    # routing -------------------------------------------------------------------------------------
    def call(self, method, path, payload=None):
        method = method.lower()
        parsed = urlparse(path)
        route, query = parsed.path, {k: v[0] for k, v in parse_qs(parsed.query).items()}
        self.state["calls"].append([method, route])
        if method == "get" and route == "/api/2.0/mlflow/experiments/get":
            return self._get_experiment(query["experiment_id"])
        if method == "post" and route == "/api/3.0/mlflow/traces/search":
            exp = payload["locations"][0]["mlflow_experiment"]["experiment_id"]
            self._maybe_fault("search")
            n = self.state["experiments"][exp]["traces"]
            return {"traces": [{"trace_id": f"tr-{i}"} for i in range(min(n, payload.get("max_results", n)))]}
        if method == "post" and route == "/api/5.0/mlflow/tracing/locations":
            return self._create_location(payload)
        m = re.fullmatch(r"/api/5\.0/mlflow/tracing/locations/([^/]+)", route)
        if method == "get" and m:
            loc = self.state["locations"].get(unquote(m.group(1)))
            if not loc:
                raise FakeHttpError(404, "RESOURCE_DOES_NOT_EXIST")
            return {"uc_table_prefix": loc}
        m = re.fullmatch(r"/api/5\.0/mlflow/experiments/([^/]+)/trace-location:link", route)
        if method == "post" and m:
            return self._link(unquote(m.group(1)), payload)
        m = re.fullmatch(r"/api/2\.1/unity-catalog/tables/([^/]+)", route)
        if method == "get" and m:
            full = unquote(m.group(1))
            self._maybe_fault(f"table:{full.rsplit('_', 1)[-1]}")
            meta = self.state["tables"].get(full)
            if not meta:
                raise FakeHttpError(404, "TABLE_DOES_NOT_EXIST")
            return meta
        raise FakeHttpError(404, "ENDPOINT_NOT_FOUND")

    def _maybe_fault(self, op, *, applied=None):
        behavior = self._take_fault(op)
        if behavior is None:
            return None
        if behavior == "timeout":
            raise FakeTimeout()
        if behavior == "timeout_after_apply":
            return "timeout_after_apply"
        if isinstance(behavior, list) and behavior[0] == "error":
            raise FakeHttpError(behavior[1], behavior[2])
        return behavior

    def _get_experiment(self, experiment_id):
        self._maybe_fault("get_experiment")
        exp = self.state["experiments"].get(experiment_id)
        if exp is None:
            raise FakeHttpError(404, "RESOURCE_DOES_NOT_EXIST")
        return {"experiment": {"experiment_id": experiment_id,
                               "tags": [{"key": k, "value": v} for k, v in sorted(exp["tags"].items())]}}

    def _create_location(self, payload):
        behavior = self._maybe_fault("create_location")
        want = payload["uc_table_prefix"]
        prefix = f"{want['catalog_name']}.{want['schema_name']}.{want['table_prefix']}"
        if not payload.get("sql_warehouse_id"):
            raise FakeHttpError(400, "INVALID_PARAMETER_VALUE")
        existing = next((lid for lid, l in self.state["locations"].items()
                         if f"{l['catalog_name']}.{l['schema_name']}.{l['table_prefix']}" == prefix), None)
        if existing is None:
            existing = f"loc-{len(self.state['locations']) + 1}"
            self.writes.append(["create_location", prefix])
            loc = dict(want, spans_table_name=f"{prefix}_otel_spans", logs_table_name=f"{prefix}_otel_logs",
                       annotations_table_name=f"{prefix}_otel_annotations")
            self.state["locations"][existing] = loc
            skip = set(self.state.get("skip_tables", []))
            for kind in ("spans", "logs", "metrics", "annotations"):
                if kind in skip:
                    continue
                full = f"{prefix}_otel_{kind}"
                cols = [{"name": c} for c in (["name", "resource", "instrumentation_scope", "metric_type"] if kind == "metrics"
                                              else ["trace_id", "span_id", "attributes"])]
                self.state["tables"][full] = {"full_name": full, "catalog_name": want["catalog_name"],
                                              "schema_name": want["schema_name"], "table_type": "MANAGED", "columns": cols}
        loc = dict(self.state["locations"][existing])
        if behavior == "wrong_prefix":
            loc["table_prefix"] = "someone_else"
        if behavior == "timeout_after_apply":
            raise FakeTimeout()
        return {"uc_table_prefix": loc}

    def _link(self, experiment_id, payload):
        behavior = self._maybe_fault("link")
        exp = self.state["experiments"].get(experiment_id)
        if exp is None:
            raise FakeHttpError(404, "RESOURCE_DOES_NOT_EXIST")
        loc = payload["uc_table_prefix"]
        prefix = f"{loc['catalog_name']}.{loc['schema_name']}.{loc['table_prefix']}"
        lid = next(k for k, l in self.state["locations"].items()
                   if f"{l['catalog_name']}.{l['schema_name']}.{l['table_prefix']}" == prefix)
        self.writes.append(["link", experiment_id, prefix])
        exp["tags"][TAG_DEST] = prefix
        exp["tags"][TAG_DEST_ID] = lid
        for kind, tag in TAG_TABLES.items():
            exp["tags"][tag] = self.state["locations"][lid][f"{kind}_table_name"]
        if behavior == "timeout_after_apply":
            raise FakeTimeout()
        return {}

    # operator-side drift -------------------------------------------------------------------------
    def unlink_out_of_band(self, experiment_id="4242"):
        tags = self.state["experiments"][experiment_id]["tags"]
        for key in [TAG_DEST, TAG_DEST_ID, *TAG_TABLES.values()]:
            tags.pop(key, None)

    def bind_foreign(self, prefix, experiment_id="4242"):
        self.state["experiments"][experiment_id]["tags"][TAG_DEST] = prefix


def bridge_adapter(fake, bridge):
    """Present a FakeWorkspace through the bridge's Api interface, as `Cli` would surface it."""
    class Adapter:
        def call(self, method, path, payload=None):
            try:
                return fake.call(method, path, payload)
            except FakeHttpError as exc:
                raise bridge.ApiError(method, path, status=exc.status, code=exc.code, exit_code=1) from None
            except FakeTimeout:
                raise bridge.ApiError(method, path, ambiguous=True) from None

        def host(self):
            return fake.host()
    return Adapter()


# ---------------------------------------------------------------------------------------------
# Statement Execution + UC catalog readback (for policy_ddl.py)
# ---------------------------------------------------------------------------------------------

_FN = re.compile(r"CREATE OR REPLACE FUNCTION (\S+)\(.*?\)\s+RETURNS .*?COMMENT '.*?'\s+RETURN\s+(.*)", re.S)
_POLICY = re.compile(
    r"CREATE OR REPLACE POLICY (\S+)\s+ON SCHEMA (\S+)\s+COMMENT '.*?'\s+(ROW FILTER|COLUMN MASK) (\S+)\s+TO (.+?)\s+"
    r"EXCEPT (.+?)\s+FOR TABLES\s+WHEN (.+?)\s+MATCH COLUMNS (.+?) AS (\w+)\s+(?:USING COLUMNS \((\w+)\)|ON COLUMN (\w+))", re.S)


class FakeCatalog:
    """Executes the uc_traces DDL into an in-memory catalog and serves it back through the REST shapes.

    `column_tags` is {tag key: {"<table>.<column>": value}}, as policy_ddl.py's bundle declares it."""

    def __init__(self, information_schema=None, column_tags=None, pending_polls=1):
        self.functions, self.policies = {}, {}
        self.identity = {}
        self.information_schema = information_schema or {}
        self.column_tags = column_tags or {}
        self.statements, self.fail_on, self.pending_polls = [], None, pending_polls
        self._results, self._n = {}, 0

    def call(self, method, path, payload=None):
        method = method.lower()
        route = urlparse(path).path
        if method == "post" and route == "/api/2.0/sql/statements":
            return self._submit(payload)
        m = re.fullmatch(r"/api/2\.0/sql/statements/([^/]+)", route)
        if method == "get" and m:
            sid = m.group(1)
            entry = self._results[sid]
            if entry["polls"] > 0:
                entry["polls"] -= 1
                return {"statement_id": sid, "status": {"state": "RUNNING"}}
            return entry["final"]
        m = re.fullmatch(r"/api/2\.1/unity-catalog/functions/([^/]+)", route)
        if method == "get" and m:
            fqn = unquote(m.group(1))
            if fqn not in self.functions:
                raise FakeHttpError(404, "RESOURCE_DOES_NOT_EXIST")
            return {"full_name": fqn, "routine_definition": self.functions[fqn]}
        m = re.fullmatch(r"/api/2\.1/unity-catalog/policies/SCHEMA/([^/]+)", route)
        if method == "get" and m:
            schema = unquote(m.group(1))
            return {"policies": [p for p in self.policies.values() if p["on_securable_fullname"] == schema]}
        raise FakeHttpError(404, "ENDPOINT_NOT_FOUND")

    def _submit(self, payload):
        self._n += 1
        sid = f"stmt-{self._n}"
        statement = payload["statement"]
        params = {p["name"]: p["value"] for p in payload.get("parameters") or []}
        self.statements.append((statement, params))
        if self.fail_on and self.fail_on(statement):
            final = {"statement_id": sid, "status": {"state": "FAILED", "error": {"error_code": "BAD_REQUEST",
                                                                                  "message": "FAKE_SERVER_DETAIL_SENTINEL"}}}
        else:
            cols, rows = self._execute(statement, params)
            final = {"statement_id": sid, "status": {"state": "SUCCEEDED"},
                     "manifest": {"schema": {"columns": [{"name": c} for c in cols]}}, "result": {"data_array": rows}}
        self._results[sid] = {"polls": self.pending_polls, "final": final}
        return {"statement_id": sid, "status": {"state": "PENDING"}}

    def _execute(self, statement, params):
        m = _FN.match(statement)
        if m:
            self.functions[m.group(1)] = m.group(2)
            return [], []
        m = _POLICY.match(statement)
        if m:
            name, schema, kind, fn, to, exc, when, match, alias, using, on = m.groups()
            principals = lambda t: [x.strip("`") for x in re.findall(r"`[^`]+`", t)]  # noqa: E731
            policy = {"name": name, "on_securable_type": "SCHEMA", "on_securable_fullname": schema,
                      "policy_type": "POLICY_TYPE_ROW_FILTER" if kind == "ROW FILTER" else "POLICY_TYPE_COLUMN_MASK",
                      "to_principals": principals(to), "except_principals": principals(exc), "for_securable_type": "TABLE",
                      "when_condition": when, "match_columns": [{"condition": match, "alias": alias}]}
            key = "row_filter" if kind == "ROW FILTER" else "column_mask"
            policy[key] = {"function_name": fn, **({"using": [{"alias": using}]} if using else {"on_column": on})}
            self.policies[name] = policy
            return [], []
        if statement.startswith("MERGE INTO") and "identity_mapping" in statement:
            ns = params["source_namespace"]
            declared = {params[f"alias_{i}"]: params[f"principal_{i}"] for i in range(len(params)) if f"alias_{i}" in params}
            for alias in list(self.identity):
                if alias not in declared:
                    self.identity[alias] = (self.identity[alias][0], False)
            for alias, principal in declared.items():
                self.identity[alias] = (principal, True)
            self.namespace = ns
            return [], []
        if "information_schema.columns" in statement:
            cols = self.information_schema.get((params["schema"], params["table"]), [])
            return ["column_name", "full_data_type"], [[c, t] for c, t in cols]
        if "information_schema.column_tags" in statement:
            tagged = self.column_tags.get(params["tag"], {})
            return ["table_name", "column_name", "tag_value"], [[*key.split(".", 1), v] for key, v in sorted(tagged.items())]
        if "FROM" in statement and "identity_mapping" in statement and "enabled" in statement:
            return ["source_author_key", "account_principal"], [[a, p] for a, (p, on) in sorted(self.identity.items()) if on]
        if statement.lstrip().startswith("SELECT"):
            return ["ok"], [[True]]
        raise AssertionError(f"FakeCatalog cannot execute: {statement[:80]}")


# ---------------------------------------------------------------------------------------------
# Stub `databricks` executable over a FakeWorkspace state file
# ---------------------------------------------------------------------------------------------

STUB = r'''#!{python}
import fcntl, json, os, sys
sys.path.insert(0, {tests!r})
from fake_workspace import FakeWorkspace, FakeHttpError, FakeTimeout
state = os.environ["FAKE_WORKSPACE_STATE"]
# Terraform reads external data sources concurrently: serialize every load-modify-save of the shared state.
_lock = open(state + ".lock", "w")
fcntl.flock(_lock, fcntl.LOCK_EX)
args = sys.argv[1:]
log = os.environ.get("FAKE_CLI_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(args) + "\n")
if "-p" in args:
    i = args.index("-p"); args = args[:i] + args[i + 2:]
ws = FakeWorkspace.load(state)
try:
    if args[:2] == ["auth", "describe"]:
        print(json.dumps({{"details": {{"host": ws.host(), "auth_type": "fake"}}}}))
        sys.exit(0)
    if args[0] != "api":
        sys.exit("stub databricks: unsupported command")
    method, path = args[1], args[2]
    payload = json.loads(args[args.index("--json") + 1]) if "--json" in args else None
    try:
        out = ws.call(method, path, payload)
    except FakeHttpError as exc:
        ws.save(state)
        sys.stderr.write(f"Error: {{exc.code}}: {{exc.message}}\n")
        sys.exit(1)
    except FakeTimeout:
        ws.save(state)
        import time; time.sleep(float(os.environ.get("FAKE_CLI_HANG_SECONDS", "0")))
        sys.exit(124)
    ws.save(state)
    print(json.dumps(out))
except SystemExit:
    raise
'''


def write_stub_cli(directory: Path) -> Path:
    path = Path(directory) / "databricks"
    path.write_text(STUB.format(python=sys.executable, tests=str(Path(__file__).resolve().parent)))
    path.chmod(0o700)
    return path


def stub_env(directory: Path, state_file: Path, **extra) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DATABRICKS_", "TF_VAR_", "TF_CLI_ARGS"))}
    env.update(PATH=str(directory) + os.pathsep + env["PATH"], FAKE_WORKSPACE_STATE=str(state_file), **extra)
    return env
