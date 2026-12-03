#!/usr/bin/env python3
"""MLflow V5 trace-location bridge: bind an experiment to a UC table prefix and discover its tables.

    read      Terraform external-data protocol. Experiment tags + V5 location -> binding status.
    ensure    local-exec. Re-read, then create the location and link the experiment if unbound and empty.
    discover  Terraform external-data protocol. Require all four physical UC tables; return their names.

Wire contract (MLflow 3.17.1 databricks_rest_store.py):
    POST /api/5.0/mlflow/tracing/locations                          {uc_table_prefix, sql_warehouse_id}
    GET  /api/5.0/mlflow/tracing/locations/{telemetry_profile_id}
    POST /api/5.0/mlflow/experiments/{experiment_id}/trace-location:link  {experiment_id, uc_table_prefix}
    GET  /api/2.0/mlflow/experiments/get?experiment_id=...          (destination-path and table tags)
    GET  /api/2.1/unity-catalog/tables/{full_name}                  (physical table check)

All calls go through `databricks api` with the optional profile, or unified authentication when
the profile is empty, so Terraform's provider and this helper act as the same principal. The
helper is self-contained: it imports nothing from the repository root. No response body, token or
CLI payload is written to stderr; failures name the operation and a sanitized error class.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import quote, urlencode, urlparse

# 45 s per CLI call, and a 1/2/4/8 s backoff (five attempts) for throttling and propagation delay.
CLI_TIMEOUT_SECONDS = 45
RETRY_DELAYS = (1, 2, 4, 8)

V5_LOCATIONS = "/api/5.0/mlflow/tracing/locations"
TAG_DESTINATION = "mlflow.experiment.databricksTraceDestinationPath"
TAG_DESTINATION_ID = "mlflow.experiment.databricksTelemetryDestinationId"
TAG_TABLES = {
    "spans": "mlflow.experiment.databricksTraceSpanStorageTable",
    "logs": "mlflow.experiment.databricksTraceLogStorageTable",
    "annotations": "mlflow.experiment.databricksTraceAnnotationsTable",
}
LOCATION_TABLE_FIELDS = {"spans": "spans_table_name", "logs": "logs_table_name", "annotations": "annotations_table_name"}
TABLE_KINDS = ("spans", "logs", "metrics", "annotations")
# Columns a metrics table must expose before it counts as the Zerobus OTel metrics table.
METRICS_REQUIRED_COLUMNS = ("name", "resource", "instrumentation_scope")

MISSING_CODES = {"RESOURCE_DOES_NOT_EXIST", "NOT_FOUND", "TABLE_DOES_NOT_EXIST", "SCHEMA_NOT_FOUND", "CATALOG_NOT_FOUND"}
UNSUPPORTED_CODES = {"ENDPOINT_NOT_FOUND", "FEATURE_DISABLED", "NOT_IMPLEMENTED"}
THROTTLE_CODES = {"RESOURCE_EXHAUSTED", "TEMPORARILY_UNAVAILABLE", "REQUEST_LIMIT_EXCEEDED"}
DENIED_CODES = {"PERMISSION_DENIED", "UNAUTHENTICATED"}
KNOWN_CODES = MISSING_CODES | UNSUPPORTED_CODES | THROTTLE_CODES | DENIED_CODES | {
    "INVALID_PARAMETER_VALUE", "BAD_REQUEST", "ALREADY_EXISTS", "INTERNAL_ERROR", "INVALID_STATE"}


class BridgeError(RuntimeError):
    """A sanitized, operator-facing failure."""


class ApiError(BridgeError):
    def __init__(self, method, path, *, status=None, code=None, exit_code=None, ambiguous=False):
        self.status, self.code, self.ambiguous = status, code, ambiguous
        route = path.split("?")[0]
        super().__init__(f"{method.upper()} {route} failed ({self.kind}; HTTP {status or 'unknown'}, "
                         f"code {code or 'unknown'}, exit {exit_code}).")

    @property
    def kind(self):
        if self.ambiguous:
            return "ambiguous outcome"
        if self.code in UNSUPPORTED_CODES or self.status == 501:
            return "unsupported route"
        if self.code in DENIED_CODES or self.status in (401, 403):
            return "permission denied"
        if self.status == 404 or self.code in MISSING_CODES:
            return "absent object"
        if self.status == 429 or self.code in THROTTLE_CODES or self.status in (502, 503, 504):
            return "throttled or unavailable"
        return "request rejected"

    @property
    def missing(self):
        return self.kind == "absent object"

    @property
    def retryable(self):
        return self.kind in ("throttled or unavailable", "ambiguous outcome")


def error_details(raw):
    """Status and error code from CLI output, without keeping any message text."""
    status, code = None, None
    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            body = json.loads(line)
        except ValueError:
            continue
        if isinstance(body, dict):
            candidate = body.get("status_code", body.get("status"))
            if str(candidate).isdigit():
                status = int(candidate)
            if body.get("error_code") in KNOWN_CODES:
                code = body["error_code"]
    if code is None:
        code = next((c for c in sorted(KNOWN_CODES) if re.search(rf"\b{c}\b", raw)), None)
    if status is None:
        match = re.search(r"\b(?:HTTP(?:/\d(?:\.\d)?)?\s+|status(?:_code| code)?[\s:=\"]+)([45]\d\d)\b", raw, re.I)
        if match:
            status = int(match[1])
    return status, code


class Cli:
    """`databricks api` with the optional profile. The profile is argv, never shell text."""

    def __init__(self, profile=None):
        self.profile = profile if profile and profile.strip() else None

    def _run(self, cmd):
        if self.profile:
            cmd = [*cmd, "-p", self.profile]
        try:
            return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=CLI_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            return None
        except OSError:
            raise BridgeError("Cannot execute the Databricks CLI; check installation and PATH.") from None

    def call(self, method, path, payload=None):
        cmd = ["databricks", "api", method, path]
        if payload is not None:
            cmd += ["--json", json.dumps(payload)]
        proc = self._run(cmd)
        if proc is None:
            raise ApiError(method, path, ambiguous=True)
        if proc.returncode:
            if re.search(r"(?i)\bprofile\b.*\b(?:not found|does not exist|no such)|cannot (?:load|resolve) .*profile", proc.stderr):
                raise BridgeError("The Databricks CLI profile is invalid or missing (output omitted).")
            status, code = error_details(proc.stderr + "\n" + proc.stdout)
            raise ApiError(method, path, status=status, code=code, exit_code=proc.returncode)
        try:
            result = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except ValueError:
            raise BridgeError(f"{method.upper()} {path.split('?')[0]} returned malformed JSON (response omitted).") from None
        if not isinstance(result, dict):
            raise BridgeError(f"{method.upper()} {path.split('?')[0]} returned an unexpected JSON type (response omitted).")
        return result

    def host(self):
        proc = self._run(["databricks", "auth", "describe", "-o", "json"])
        if proc is None or proc.returncode:
            raise BridgeError("`databricks auth describe` failed; check the profile or environment authentication.")
        try:
            body = json.loads(proc.stdout)
        except ValueError:
            raise BridgeError("`databricks auth describe` returned malformed JSON (output omitted).") from None
        host = (body.get("details") or {}).get("host") or body.get("host")
        if not host:
            raise BridgeError("`databricks auth describe` reported no workspace host.")
        return host


def make_api(profile):
    return Cli(profile)


def normalize_host(host):
    parsed = urlparse(host if "://" in host else f"https://{host}")
    return (parsed.hostname or "").lower()


def check_host(api, provider_host):
    if not provider_host:
        return
    if normalize_host(api.host()) != normalize_host(provider_host):
        raise BridgeError("The CLI/SDK workspace host differs from the Terraform provider host; "
                          "configure both for the same workspace and principal.")


def with_retries(fn, *, what, retry_missing=False):
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            return fn()
        except ApiError as exc:
            transient = exc.retryable or (retry_missing and exc.missing)
            if not transient or attempt == len(RETRY_DELAYS):
                raise
            delay = RETRY_DELAYS[attempt]
            sys.stderr.write(f"{what}: {exc.kind} (attempt {attempt + 1}/{len(RETRY_DELAYS) + 1}); retrying in {delay}s.\n")
            time.sleep(delay)


# ---------------------------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------------------------

def desired(q):
    for key in ("catalog", "schema", "table_prefix"):
        if not re.fullmatch(r"[a-z][a-z0-9_]*", q.get(key) or ""):
            raise BridgeError(f"{key} must be a lowercase identifier.")
    if not re.fullmatch(r"[0-9]+", q.get("experiment_id") or ""):
        raise BridgeError("experiment_id must be numeric.")
    return f"{q['catalog']}.{q['schema']}.{q['table_prefix']}"


def experiment_tags(api, experiment_id):
    got = with_retries(lambda: api.call("get", "/api/2.0/mlflow/experiments/get?" + urlencode({"experiment_id": experiment_id})),
                       what="experiment read")
    exp = got.get("experiment")
    if not isinstance(exp, dict):
        raise BridgeError("Experiment read returned no experiment object (response omitted).")
    return {t["key"]: t.get("value", "") for t in exp.get("tags") or [] if isinstance(t, dict) and "key" in t}


def experiment_has_traces(api, experiment_id):
    body = {"locations": [{"type": "MLFLOW_EXPERIMENT", "mlflow_experiment": {"experiment_id": experiment_id}}],
            "max_results": 1}
    got = with_retries(lambda: api.call("post", "/api/3.0/mlflow/traces/search", body), what="trace search")
    return bool(got.get("traces"))


def location_by_id(api, location_id):
    got = with_retries(lambda: api.call("get", f"{V5_LOCATIONS}/{quote(location_id, safe='')}"), what="location read")
    loc = got.get("uc_table_prefix")
    if not isinstance(loc, dict):
        raise BridgeError("V5 location read returned no uc_table_prefix (response omitted).")
    return loc


def prefix_of(loc):
    return f"{loc.get('catalog_name')}.{loc.get('schema_name')}.{loc.get('table_prefix')}"


def state(api, q):
    """Binding status of the experiment: bound | unbound | experiment_absent. Conflicts raise."""
    want = desired(q)
    try:
        tags = experiment_tags(api, q["experiment_id"])
    except ApiError as exc:
        if exc.missing:
            return {"status": "experiment_absent", "actual_prefix": "", "location_id": "", "tables": {}}
        raise
    actual = tags.get(TAG_DESTINATION, "")
    if not actual:
        if experiment_has_traces(api, q["experiment_id"]):
            raise BridgeError("The destination experiment is unbound but already holds traces; linking would strand "
                              "them. Operator decision required: copy them separately or use a fresh experiment.")
        return {"status": "unbound", "actual_prefix": "", "location_id": "", "tables": {}}
    if actual != want:
        raise BridgeError(f"The experiment is bound to a different trace location ({actual}); this deployment "
                          f"wants {want}. Relinking can strand data: operator decision required.")
    tables = {k: tags.get(tag, "") for k, tag in TAG_TABLES.items()}
    location_id = tags.get(TAG_DESTINATION_ID, "")
    if location_id:
        loc = location_by_id(api, location_id)
        if prefix_of(loc) != want:
            raise BridgeError("The experiment's telemetry destination resolves to a different prefix than its "
                              "destination-path tag; conflicting table identity, operator decision required.")
        for kind, field in LOCATION_TABLE_FIELDS.items():
            backend = loc.get(field) or ""
            if tables[kind] and backend and tables[kind] != backend:
                raise BridgeError(f"The {kind} table differs between the experiment tags and the V5 location; "
                                  "conflicting table identity, operator decision required.")
            tables[kind] = tables[kind] or backend
    return {"status": "bound", "actual_prefix": actual, "location_id": location_id, "tables": tables}


# ---------------------------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------------------------

def cmd_read(api, q):
    check_host(api, q.get("host"))
    s = state(api, q)
    return {"status": s["status"], "actual_prefix": s["actual_prefix"], "location_id": s["location_id"],
            **{k: s["tables"].get(k, "") for k in ("spans", "logs", "annotations")}}


def cmd_ensure(api, q):
    check_host(api, q.get("host"))
    want = desired(q)
    s = state(api, q)
    if s["status"] == "bound":
        sys.stderr.write(f"Experiment already bound to {want}; nothing to do.\n")
        return
    if s["status"] == "experiment_absent":
        raise BridgeError("The destination experiment does not exist; Terraform must create it first.")
    catalog, schema, prefix = want.split(".")
    body = {"uc_table_prefix": {"catalog_name": catalog, "schema_name": schema, "table_prefix": prefix},
            "sql_warehouse_id": q["warehouse_id"]}
    # CreateLocation is create-or-get, so retrying an ambiguous create cannot fork the location.
    created = with_retries(lambda: api.call("post", V5_LOCATIONS, body), what="location create")
    loc = created.get("uc_table_prefix")
    if not isinstance(loc, dict) or prefix_of(loc) != want:
        raise BridgeError("The V5 location create returned a different or missing uc_table_prefix (response omitted).")
    link_path = f"/api/5.0/mlflow/experiments/{quote(q['experiment_id'], safe='')}/trace-location:link"
    link_body = {"experiment_id": q["experiment_id"], "uc_table_prefix": loc}
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            api.call("post", link_path, link_body)
            break
        except ApiError as exc:
            if not exc.retryable or attempt == len(RETRY_DELAYS):
                raise
            # Ambiguous or throttled link: read before retrying, it may have been applied.
            if state(api, q)["status"] == "bound":
                break
            time.sleep(RETRY_DELAYS[attempt])
    for attempt in range(len(RETRY_DELAYS) + 1):
        if state(api, q)["status"] == "bound":
            sys.stderr.write(f"Linked experiment to {want}.\n")
            return
        if attempt < len(RETRY_DELAYS):
            sys.stderr.write(f"Binding not visible yet (attempt {attempt + 1}/{len(RETRY_DELAYS) + 1}).\n")
            time.sleep(RETRY_DELAYS[attempt])
    raise BridgeError("The link call succeeded but the experiment never reported the binding.")


def uc_table(api, full_name):
    return with_retries(lambda: api.call("get", f"/api/2.1/unity-catalog/tables/{quote(full_name, safe='')}"),
                        what=f"table check {full_name.rsplit('.', 1)[-1]}", retry_missing=True)


def cmd_discover(api, q):
    check_host(api, q.get("host"))
    want = desired(q)
    s = state(api, q)
    if s["status"] != "bound":
        raise BridgeError("The experiment is not bound to its trace location. If it is empty, repair with: "
                          "terraform plan -replace=module.trace_location.terraform_data.binding -out=repair.tfplan")
    catalog, schema, prefix = want.split(".")
    names = dict(s["tables"])
    names["metrics"] = f"{want}_otel_metrics"
    out = {"prefix": want, "location_id": s["location_id"]}
    for kind in TABLE_KINDS:
        full = names.get(kind) or ""
        if full.count(".") != 2 or not full.startswith(f"{catalog}.{schema}.") or not full.split(".")[2].startswith(prefix):
            raise BridgeError(f"The backend reported no usable {kind} table name inside {catalog}.{schema} for prefix {prefix}.")
        try:
            meta = uc_table(api, full)
        except ApiError as exc:
            if exc.missing:
                raise BridgeError(f"The {kind} table {full} is absent; discovery requires all four tables.") from None
            raise
        if meta.get("catalog_name") != catalog or meta.get("schema_name") != schema or meta.get("full_name", full) != full:
            raise BridgeError(f"The {kind} table resolved outside {catalog}.{schema}; conflicting table identity.")
        if meta.get("table_type") not in ("MANAGED", "EXTERNAL"):
            raise BridgeError(f"The {kind} object {full} is not a table (type {meta.get('table_type') or 'unknown'}).")
        if kind == "metrics":
            cols = {c.get("name") for c in meta.get("columns") or []}
            missing = [c for c in METRICS_REQUIRED_COLUMNS if c not in cols]
            if missing:
                raise BridgeError(f"The metrics candidate {full} lacks the OTel metrics columns {', '.join(missing)}.")
        out[kind] = full
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in ("read", "ensure", "discover"):
        sys.stderr.write("usage: uc_trace_location.py read|ensure|discover\n")
        return 2
    op = argv[0]
    try:
        if op == "ensure":
            q = {"profile": os.getenv("UC_TRACE_PROFILE", ""), "host": os.getenv("UC_TRACE_HOST", ""),
                 "experiment_id": os.getenv("UC_TRACE_EXPERIMENT_ID", ""), "catalog": os.getenv("UC_TRACE_CATALOG", ""),
                 "schema": os.getenv("UC_TRACE_SCHEMA", ""), "table_prefix": os.getenv("UC_TRACE_TABLE_PREFIX", ""),
                 "warehouse_id": os.getenv("UC_TRACE_WAREHOUSE_ID", "")}
            if not q["warehouse_id"]:
                raise BridgeError("UC_TRACE_WAREHOUSE_ID is required to create a trace location.")
            cmd_ensure(make_api(q["profile"]), q)
            return 0
        q = json.load(sys.stdin)
        if not isinstance(q, dict):
            raise BridgeError("Terraform query must be a JSON object.")
        result = (cmd_read if op == "read" else cmd_discover)(make_api(q.get("profile")), q)
        json.dump({k: str(v) for k, v in result.items()}, sys.stdout)
        return 0
    except BridgeError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    except (KeyError, TypeError, ValueError):
        sys.stderr.write("Invalid bridge input or response structure; payload omitted.\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
