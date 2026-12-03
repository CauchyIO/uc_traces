#!/usr/bin/env python3
"""Execute and verify the uc_traces ABAC DDL through the Statement Execution API.

    describe  Terraform external-data protocol. Check the coverage profile against itself (known classes,
              one trace_id per table, a type-correct mask class wherever the sensitivity needs one) and
              against information_schema.columns: any unknown, missing or retyped column fails the plan.
    apply     local-exec. Run the rendered SQL bundle (UC_ABAC_BUNDLE) statement by statement, polling
              each to a terminal state, then run its check_* statements.
    verify    Terraform external-data protocol. Read back routine definitions, policy arguments and
              principal lists, column tags, the identity mapping and the acceptance checks; fail on
              drift, a partial apply or a foreign policy in scope.

Statements are separated by `-- statement: <label>` lines. Every call goes through `databricks api` with
the optional profile; nothing but object names, sanitized error classes and digests reaches stderr/stdout.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import quote, urlencode, urlparse

CLI_TIMEOUT_SECONDS = 45          # per-call budget, the same as modules/uc_trace_location
POLL_DELAYS = (1, 2, 4, 8)        # backoff between statement polls; the warehouse enforces the statement timeout
STATEMENT_WAIT = "50s"            # the longest synchronous wait the Statement Execution API accepts
TERMINAL = {"SUCCEEDED", "FAILED", "CANCELED", "CLOSED"}
STATEMENT_MARK = re.compile(r"^-- statement: ([a-z0-9_]+)\s*$", re.M)
PARAM = re.compile(r"(?<![:\w]):([a-z_][a-z0-9_]*)\b")

# The two column vocabularies (equal to scripts/trace_contract.py and main.tf; the tests pin all three).
# A payload class says what the data is. A mask class names the one mask policy of a column and with it the
# one physical type that policy takes and returns (None: any type; the struct classes come from the profile).
PAYLOAD_CLASSES = ("structural", "identifier", "metadata", "prompt_payload", "tool_payload", "secret_bearing")
UNMASKED_CLASSES = ("structural", "trace_id")
CLASS_TYPES = {"structural": None, "trace_id": "string", "text": "string", "attributes": "variant", "log_body": "variant"}


class DdlError(RuntimeError):
    """Sanitized failure: object names and error classes only."""


class DdlApiError(DdlError):
    """A REST call failed; `code` is the error class, `missing` tells an absent object from other failures."""

    def __init__(self, method, path, code=None):
        self.code = code
        super().__init__(f"{method.upper()} {path.split('?')[0]} failed (code {code or 'unknown'})")

    @property
    def missing(self):
        return self.code in {"RESOURCE_DOES_NOT_EXIST", "NOT_FOUND", "FUNCTION_DOES_NOT_EXIST"}


# ---------------------------------------------------------------------------------------------
# Rendering and splitting
# ---------------------------------------------------------------------------------------------

def split_statements(sql: str) -> list[tuple[str, str]]:
    parts = STATEMENT_MARK.split(sql)
    out = []
    for label, body in zip(parts[1::2], parts[2::2]):
        text = "\n".join(line for line in body.strip().splitlines() if not line.lstrip().startswith("--")).strip()
        out.append((label, text.rstrip(";").strip()))
    if len({label for label, _ in out}) != len(out):
        raise DdlError("duplicate statement labels in the rendered bundle")
    return out


def strip_literals(sql: str) -> str:
    """SQL with string literals and quoted identifiers blanked, so `:name` inside a regex is not a parameter."""
    out, i, n = [], 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch in "'`" or (ch in "rR" and i + 1 < n and sql[i + 1] == "'" and (i == 0 or not (sql[i - 1].isalnum() or sql[i - 1] == "_"))):
            raw = ch in "rR"
            quote = "'" if raw else ch
            i += 2 if raw else 1
            while i < n:
                if not raw and quote == "'" and sql[i] == "\\":
                    i += 2
                    continue
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote and not raw:
                        i += 2
                        continue
                    break
                i += 1
            i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def normalize_sql(text: str) -> str:
    """Whitespace-insensitive SQL. Submitted statements carry no comments (split_statements drops them)."""
    return re.sub(r"\s+", " ", text or "").strip().rstrip(";").strip()


def normalize_type(text: str) -> str:
    return re.sub(r"\s+|`", "", (text or "").lower()).replace("notnull", "")


def sql_string(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def sql_identifier(value: str) -> str:
    return "`" + str(value).replace("`", "``") + "`"


# ---------------------------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------------------------

def _error_code(raw: str):
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                body = json.loads(line)
            except ValueError:
                continue
            code = body.get("error_code") if isinstance(body, dict) else None
            if isinstance(code, str) and re.fullmatch(r"[A-Z_]{3,64}", code):
                return code
    match = re.search(r"\b(PERMISSION_DENIED|RESOURCE_DOES_NOT_EXIST|NOT_FOUND|INVALID_PARAMETER_VALUE|"
                      r"UNAUTHENTICATED|RESOURCE_EXHAUSTED|TEMPORARILY_UNAVAILABLE)\b", raw)
    return match.group(1) if match else None


class Cli:
    def __init__(self, profile=None):
        self.profile = profile if profile and profile.strip() else None

    def call(self, method, path, payload=None):
        cmd = ["databricks", "api", method, path] + (["--json", json.dumps(payload)] if payload is not None else [])
        if self.profile:
            cmd += ["-p", self.profile]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=CLI_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            raise DdlError(f"{method.upper()} {path.split('?')[0]} timed out after {CLI_TIMEOUT_SECONDS}s") from None
        except OSError:
            raise DdlError("cannot execute the Databricks CLI; check installation and PATH") from None
        if proc.returncode:
            raise DdlApiError(method, path, _error_code(proc.stderr + proc.stdout))
        try:
            body = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except ValueError:
            raise DdlError(f"{method.upper()} {path.split('?')[0]} returned malformed JSON (omitted)") from None
        if not isinstance(body, dict):
            raise DdlError(f"{method.upper()} {path.split('?')[0]} returned an unexpected JSON type (omitted)")
        return body

    def host(self):
        cmd = ["databricks", "auth", "describe", "-o", "json"] + (["-p", self.profile] if self.profile else [])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=CLI_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired):
            raise DdlError("`databricks auth describe` failed") from None
        try:
            body = json.loads(proc.stdout)
        except ValueError:
            raise DdlError("`databricks auth describe` returned malformed JSON (omitted)") from None
        host = (body.get("details") or {}).get("host") or body.get("host")
        if proc.returncode or not host:
            raise DdlError("`databricks auth describe` reported no workspace host")
        return host


def make_api(profile):
    return Cli(profile)


def check_host(api, provider_host):
    if not provider_host:
        return
    norm = lambda h: (urlparse(h if "://" in h else f"https://{h}").hostname or "").lower()  # noqa: E731
    if norm(api.host()) != norm(provider_host):
        raise DdlError("the CLI workspace host differs from the Terraform provider host")


class Statements:
    def __init__(self, api, warehouse_id, sleep=None):
        self.api, self.warehouse_id = api, warehouse_id
        self.sleep = sleep if sleep is not None else (lambda seconds: time.sleep(seconds))
        self.submitted = []

    def run(self, label, statement, params=None):
        bare = strip_literals(statement)
        used = {k: v for k, v in (params or {}).items() if re.search(rf"(?<![:\w]):{re.escape(k)}\b", bare)}
        unbound = set(PARAM.findall(bare)) - set(used)
        if unbound:
            raise DdlError(f"statement {label} references unbound parameters {sorted(unbound)}")
        body = {"warehouse_id": self.warehouse_id, "statement": statement, "wait_timeout": STATEMENT_WAIT,
                "on_wait_timeout": "CONTINUE", "format": "JSON_ARRAY", "disposition": "INLINE",
                "parameters": [{"name": k, "value": str(v), "type": "STRING"} for k, v in sorted(used.items())]}
        self.submitted.append(label)
        resp = self.api.call("post", "/api/2.0/sql/statements", body)
        attempt, start = 0, time.monotonic()
        while (resp.get("status") or {}).get("state") not in TERMINAL:
            self.sleep(POLL_DELAYS[min(attempt, len(POLL_DELAYS) - 1)])
            attempt += 1
            resp = self.api.call("get", f"/api/2.0/sql/statements/{quote(resp['statement_id'], safe='')}")
        status = resp["status"]
        if status["state"] != "SUCCEEDED":
            err = status.get("error") or {}
            raise DdlError(f"statement {label} {status['state']} after {time.monotonic() - start:.1f}s "
                           f"(error {err.get('error_code') or 'unknown'})")
        cols = [c["name"] for c in ((resp.get("manifest") or {}).get("schema") or {}).get("columns", [])]
        return [dict(zip(cols, row)) for row in ((resp.get("result") or {}).get("data_array") or [])]


# ---------------------------------------------------------------------------------------------
# describe: coverage consistency and physical column coverage
# ---------------------------------------------------------------------------------------------

def coverage_problems(coverage):
    """What Unity Catalog cannot check for us: the profile's own invariants."""
    types = {**CLASS_TYPES, **{cls: normalize_type(t) for cls, t in coverage["mask_types"].items()}}
    for kind, spec in coverage["reader_tables"].items():
        if [c.get("class") for c in spec["columns"].values()].count("trace_id") != 1:
            yield f"{kind}: needs exactly one trace_id column for the row filter"
        for col, c in spec["columns"].items():
            cls, sensitivity = c.get("class"), c.get("sensitivity")
            if sensitivity not in PAYLOAD_CLASSES:
                yield f"{kind}.{col}: unknown sensitivity"
            elif cls in UNMASKED_CLASSES and sensitivity not in PAYLOAD_CLASSES[:2]:
                yield f"{kind}.{col}: {sensitivity} data needs a mask class"
            if cls not in types:
                yield f"{kind}.{col}: unknown mask class"
            elif types[cls] not in (None, normalize_type(c["type"])):
                yield f"{kind}.{col}: type differs from the one type of mask class {cls}"
    for key, sensitivity in coverage["attribute_sensitivity"].items():
        if sensitivity not in PAYLOAD_CLASSES:
            yield f"attribute {key}: unknown sensitivity"


def describe(api, q):
    tables = json.loads(q["tables"])
    profile = json.loads(q["coverage"])
    inconsistent = list(coverage_problems(profile))
    if inconsistent:
        raise DdlError("coverage profile is inconsistent; reader grants stay blocked:\n  " + "\n  ".join(inconsistent))
    coverage = profile["reader_tables"]
    st = Statements(api, q["warehouse_id"])
    actual = {}
    for kind, full in sorted(tables.items()):
        if not full:
            continue
        catalog, schema, table = full.split(".")
        rows = st.run(f"describe_{kind}",
                      f"SELECT column_name, full_data_type FROM {sql_identifier(catalog)}.information_schema.columns "
                      "WHERE table_schema = :schema AND table_name = :table ORDER BY ordinal_position",
                      {"schema": schema, "table": table})
        if not rows:
            raise DdlError(f"table {full} has no columns visible to the deployer (absent or not readable)")
        actual[kind] = {r["column_name"]: normalize_type(r["full_data_type"]) for r in rows}
    problems = []
    for kind, spec in coverage.items():
        if kind not in actual:
            problems.append(f"{kind}: reader table missing from the discovered tables")
            continue
        want = {c: normalize_type(v["type"]) for c, v in spec["columns"].items()}
        for col in sorted(set(actual[kind]) - set(want)):
            problems.append(f"{kind}.{col}: column not covered by any policy class")
        for col in sorted(set(want) - set(actual[kind])):
            problems.append(f"{kind}.{col}: covered column absent from the physical table")
        for col in sorted(set(want) & set(actual[kind])):
            if want[col] != actual[kind][col]:
                problems.append(f"{kind}.{col}: type differs from the coverage map")
    if problems:
        raise DdlError("physical schema is not fully covered; reader grants stay blocked:\n  " + "\n  ".join(problems))
    revision = hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest()
    return {"coverage_revision": revision, "tables": json.dumps(sorted(actual)),
            "columns": str(sum(len(v) for v in actual.values()))}


# ---------------------------------------------------------------------------------------------
# apply
# ---------------------------------------------------------------------------------------------

def apply(api, bundle, sleep=None):
    st = Statements(api, bundle["warehouse_id"], sleep=sleep)
    statements = [(section, label, text) for section in bundle["sections"]
                  for label, text in split_statements(section["sql"])]
    ddl = [s for s in statements if not s[1].startswith("check_")]
    checks = [s for s in statements if s[1].startswith("check_")]
    done = []
    for section, label, text in ddl + checks:
        try:
            st.run(label, text, bundle.get("params"))
        except DdlError as exc:
            raise DdlError(f"{exc}; partial apply: {len(done)} of {len(ddl) + len(checks)} statements succeeded "
                           f"({', '.join(done) or 'none'}). Re-apply replaces every owned definition in place.") from None
        done.append(label)
        sys.stderr.write(f"applied {section['name']}/{label}\n")
    return done


# ---------------------------------------------------------------------------------------------
# verify: readback and drift detection
# ---------------------------------------------------------------------------------------------

FUNCTION_DDL = re.compile(r"^CREATE OR REPLACE FUNCTION (\S+)\((.*?)\)\s+RETURNS (.+?)\s+COMMENT '(?:[^'\\]|\\.)*'\s+RETURN\s+(.*)$", re.S)
POLICY_DDL = re.compile(
    r"^CREATE OR REPLACE POLICY (\S+)\s+ON SCHEMA (\S+)\s+COMMENT '(?:[^'\\]|\\.)*'\s+(ROW FILTER|COLUMN MASK) (\S+)\s+"
    r"TO (.+?)\s+EXCEPT (.+?)\s+FOR TABLES\s+WHEN (.+?)\s+MATCH COLUMNS (.+?) AS (\w+)\s+(?:USING COLUMNS \((\w+)\)|ON COLUMN (\w+))$", re.S)


def _principals(text):
    return sorted(p.strip().strip("`").replace("``", "`") for p in re.findall(r"`(?:[^`]|``)*`", text))


def expected_objects(bundle):
    functions, policies = {}, {}
    for section in bundle["sections"]:
        for label, text in split_statements(section["sql"]):
            if label.startswith("function_"):
                m = FUNCTION_DDL.match(text)
                if not m:
                    raise DdlError(f"cannot parse rendered function {label}")
                functions[m.group(1).lower()] = {"body": normalize_sql(m.group(4)), "returns": normalize_type(m.group(3))}
            elif label.startswith("policy_"):
                m = POLICY_DDL.match(text)
                if not m:
                    raise DdlError(f"cannot parse rendered policy {label}")
                name, schema, kind, fn, to, exc, when, match, alias, using, on = m.groups()
                policies[name] = {"schema": schema.lower(), "type": "POLICY_TYPE_ROW_FILTER" if kind == "ROW FILTER" else "POLICY_TYPE_COLUMN_MASK",
                                  "function": fn.lower(), "to": _principals(to), "except": _principals(exc),
                                  "when": normalize_sql(when), "match": normalize_sql(match), "alias": alias,
                                  "column": using or on}
    return functions, policies


def _list_policies(api, schema_full):
    out, token = [], None
    while True:
        query = {"include_inherited": "false"}
        if token:
            query["page_token"] = token
        page = api.call("get", f"/api/2.1/unity-catalog/policies/SCHEMA/{quote(schema_full, safe='')}?{urlencode(query)}")
        out.extend(page.get("policies") or [])
        token = page.get("next_page_token")
        if not token:
            return out


def verify(api, q):
    bundle = json.loads(q["bundle"])
    functions, policies = expected_objects(bundle)
    drift = []
    for fqn, want in sorted(functions.items()):
        try:
            got = api.call("get", f"/api/2.1/unity-catalog/functions/{quote(fqn, safe='')}")
        except DdlApiError as exc:
            if not exc.missing:
                raise
            drift.append(f"function {fqn}: missing (partial apply or out-of-band drop)")
            continue
        if normalize_sql(got.get("routine_definition")) != want["body"]:
            drift.append(f"function {fqn}: definition differs from the rendered DDL")
    schema_full = bundle["telemetry_schema"]
    seen = {}
    for p in _list_policies(api, schema_full):
        seen[p.get("name")] = p
    for name, want in sorted(policies.items()):
        got = seen.pop(name, None)
        if got is None:
            drift.append(f"policy {name}: missing (partial apply or out-of-band drop)")
            continue
        fn = ((got.get("row_filter") or got.get("column_mask") or {}).get("function_name") or "").lower()
        alias_ok = any(m.get("alias") == want["alias"] and normalize_sql(m.get("condition")) == want["match"]
                       for m in got.get("match_columns") or [])
        checks = {
            "type": got.get("policy_type") == want["type"],
            "function": fn == want["function"],
            "to": sorted(got.get("to_principals") or []) == want["to"],
            "except": sorted(got.get("except_principals") or []) == want["except"],
            "when": normalize_sql(got.get("when_condition")) == want["when"],
            "match": alias_ok,
        }
        drift += [f"policy {name}: {field} differs" for field, ok in checks.items() if not ok]
    own_tags = set(bundle["column_tags"]) | {t.split("'")[1] for p in policies.values() for t in [p["when"]] if "'" in t}
    for name in sorted(n for n in seen if n):
        extra = seen[name]
        sec_type = (extra.get("on_securable_type") or "SCHEMA").upper()
        sec_name = (extra.get("on_securable_fullname") or schema_full).lower()
        when_tags = set(re.findall(r"has_tag(?:_value)?\s*\(\s*'([^']+)'", extra.get("when_condition") or ""))
        match_tags = {t for m in (extra.get("match_columns") or []) for t in re.findall(r"has_tag(?:_value)?\s*\(\s*'([^']+)'", m.get("condition") or "")}
        gated_tags = when_tags | match_tags
        if (sec_type != "SCHEMA" or sec_name != schema_full.lower()) and gated_tags and gated_tags.isdisjoint(own_tags):
            continue
        drift.append(f"policy {name}: not owned by this deployment but in scope of {schema_full}; "
                     "one effective filter/mask per table and column cannot be guaranteed")
    st = Statements(api, bundle["warehouse_id"])
    catalog, schema = schema_full.split(".")
    got_tags = {}
    for tag, expected in sorted(bundle["column_tags"].items()):
        rows = st.run("verify_column_tags",
                      f"SELECT table_name, column_name, tag_value FROM {sql_identifier(catalog)}.information_schema.column_tags "
                      "WHERE schema_name = :schema AND tag_name = :tag", {"schema": schema, "tag": tag})
        got_tags[tag] = {f"{r['table_name']}.{r['column_name']}": r["tag_value"] for r in rows}
        for column, want in sorted(expected.items()):
            if got_tags[tag].get(column) != want:
                drift.append(f"column tag {tag} on {column}: expected {want}, found {got_tags[tag].get(column) or 'none'}")
    mappings = st.run("verify_identity_mapping",
                      f"SELECT source_author_key, account_principal FROM {bundle['identity_mapping_table']} "
                      "WHERE source_namespace = :source_namespace AND enabled", bundle["params"])
    got_map = {r["source_author_key"]: r["account_principal"] for r in mappings}
    if got_map != bundle["identity_mappings"]:
        drift.append("identity mapping: enabled rows differ from the declared mappings")
    for section in bundle["sections"]:
        for label, text in split_statements(section["sql"]):
            if label.startswith("check_"):
                try:
                    st.run(label, text, bundle["params"])
                except DdlError as exc:
                    drift.append(f"{label}: {exc}")
    if drift:
        raise DdlError("ABAC readback found drift; reader grants stay blocked:\n  " + "\n  ".join(drift) +
                       "\nRepair: terraform plan -replace=module.abac.terraform_data.policy_sql -out=repair.tfplan")
    digest = hashlib.sha256(json.dumps({"f": functions, "p": policies, "t": got_tags}, sort_keys=True).encode()).hexdigest()
    return {"revision": digest, "functions": str(len(functions)), "policies": str(len(policies)),
            "column_tags": str(sum(len(v) for v in bundle["column_tags"].values()))}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in ("describe", "apply", "verify"):
        sys.stderr.write("usage: policy_ddl.py describe|apply|verify\n")
        return 2
    try:
        if argv[0] == "apply":
            raw = os.environ.get("UC_ABAC_BUNDLE")
            if not raw:
                raise DdlError("UC_ABAC_BUNDLE is not set")
            bundle = json.loads(raw)
            api = make_api(os.environ.get("UC_ABAC_PROFILE", ""))
            check_host(api, os.environ.get("UC_ABAC_HOST", ""))
            apply(api, bundle)
            return 0
        q = json.load(sys.stdin)
        api = make_api(q.get("profile"))
        check_host(api, q.get("host", ""))
        result = describe(api, q) if argv[0] == "describe" else verify(api, q)
        json.dump({k: str(v) for k, v in result.items()}, sys.stdout)
        return 0
    except DdlError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    except (KeyError, TypeError, ValueError):
        sys.stderr.write("invalid policy_ddl input or response structure; payload omitted\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
