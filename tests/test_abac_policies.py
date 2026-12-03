"""ABAC module: rendering, policy structure, the four axes, regex parity, coverage, execution, readback and drift.

Three witnesses, each labeled for what it is:
  * Terraform's own templatefile() proves the rendering helper used here byte for byte.
  * SQLite executes the rendered row-filter body. Joins, aggregates, NULL logic and the CASE are SQLite's own;
    only three Databricks builtins (is_account_group_member, session_user, count_if) are supplied by the test.
    It also executes the two scalar masks. The VARIANT and struct masks use Databricks map and JSON functions,
    so they are verified by structure and regex parity only.
  * `FakeCatalog` (tests/fake_workspace.py) is an in-process stand-in that stores the DDL it is given and serves
    it back through the Unity Catalog REST shapes: it proves submission, polling, readback and drift detection.
None of them proves that Unity Catalog enforces the policies; only a live workspace can.
"""
import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / "uc_abac_policies"
spec = importlib.util.spec_from_file_location("policy_ddl", MODULE / "policy_ddl.py")
ddl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ddl)
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import trace_contract as tc  # noqa: E402
from fake_workspace import FakeCatalog, FakeHttpError  # noqa: E402

PROFILES = {"mlflow": json.loads((MODULE / "coverage.json").read_text()),
            "claude_code": json.loads((MODULE / "coverage_claude_code.json").read_text())}
COVERAGE = PROFILES["claude_code"]
CATALOG, TELEMETRY, GOV = "otel_traces", "telemetry", "governance"
PREFIX = f"{CATALOG}.{TELEMETRY}.agent"
TABLES = {kind: f"{PREFIX}_otel_{kind}" for kind in ("spans", "logs", "metrics")}
MAPPINGS = {"alice": "alice@example.com", "bob": "bob@example.com", "carol": "carol@example.com"}
INGEST = "00000000-0000-0000-0000-000000000000"
MASK_CLASSES = ("text", "attributes", "log_body", "events", "links", "status", "resource", "scope")
FUNCTIONS = ("audience", "can_read_trace", "classify_compartment", "classify_sensitivity", "scrub_credentials",
             "redact_paths", *(f"mask_{cls}" for cls in MASK_CLASSES))


class Api:
    """FakeCatalog through policy_ddl's API contract, as `Cli` surfaces failures (a typed, sanitized error)."""

    def __init__(self, cat):
        self.cat = cat

    def call(self, method, path, payload=None):
        try:
            return self.cat.call(method, path, payload)
        except FakeHttpError as exc:
            raise ddl.DdlApiError(method, path, exc.code) from None


def render(template, variables):
    """Terraform's templatefile() for the plain `${name}` subset the templates use (proven against Terraform below)."""
    return re.sub(r"\$\{([a-z_]+)\}", lambda match: str(variables[match.group(1)]), template)


def template_vars(mappings=MAPPINGS, coverage=COVERAGE, rules=None, **overrides):
    """Mirror of modules/uc_abac_policies/main.tf local.template_vars (the HCL side is pinned in wiring.tftest.hcl)."""
    rules = tc.DEFAULT_COMPARTMENT_RULES if rules is None else rules
    keys = coverage["attribute_sensitivity"]
    array = lambda items: "array(" + ", ".join(f"'{item}'" for item in items) + ")"  # noqa: E731
    return {
        "identity_mapping_table": f"{CATALOG}.{GOV}.identity_mapping", "trace_access_table": f"{CATALOG}.{GOV}.trace_access",
        "governance_schema": f"{CATALOG}.{GOV}", "telemetry_schema": f"{CATALOG}.{TELEMETRY}",
        "admin_group_literal": "'trace_admin'", "coach_group_literal": "'trace_coach'", "destination_prefix_literal": f"'{PREFIX}'",
        "attribute_allowlist": array(sorted(keys)),
        "payload_attribute_keys": array(sorted(k for k, cls in keys.items() if cls in tc.COACH_MASKED_CLASSES)),
        "compartment_cases": "\n  ".join(f"WHEN v RLIKE r'{rules[name]}' THEN '{name}'" for name in sorted(rules)),
        **{f"{cls}_type": coverage["mask_types"][cls] for cls in ("events", "links", "status", "resource", "scope")},
        "policy_prefix": "uc_traces", "reader_principals": "`account users`", "exempt_principals": f"`{INGEST}`",
        "table_tag": "uc_traces_scope", "column_tag": "uc_traces_class",
        "mapping_rows": ",\n    ".join(f"(:source_namespace, :alias_{i}, :principal_{i})" for i, _ in enumerate(sorted(mappings))),
        **overrides,
    }


def rendered(**kwargs):
    """The bundle sections, as main.tf local.sections builds them: the mask policy template once per class."""
    v = template_vars(**kwargs)
    read = lambda name: (MODULE / "sql" / f"{name}.sql.tftpl").read_text()  # noqa: E731
    policies = [render(read("policy_row_filter"), v)] + [render(read("policy_mask"), {**v, "mask_class": cls}) for cls in MASK_CLASSES]
    return [*({"name": name, "sql": render(read(name), v)} for name in ("identity_mapping", "row_filter", "masks")),
            {"name": "policies", "sql": "\n".join(policies)}]


def statements(**kwargs):
    return {label: text for section in rendered(**kwargs) for label, text in ddl.split_statements(section["sql"])}


def column_tags(coverage=COVERAGE):
    columns = {f"{TABLES[kind].split('.')[2]}.{col}": c for kind, spec_ in coverage["reader_tables"].items() for col, c in spec_["columns"].items()}
    return {"uc_traces_class": {key: c["class"] for key, c in columns.items() if c["class"] != "structural"},
            "uc_traces_sensitivity": {key: c["sensitivity"] for key, c in columns.items()}}


def bundle(mappings=MAPPINGS):
    aliases = sorted(mappings)
    params = {"source_namespace": "claude_code", **{f"alias_{i}": a for i, a in enumerate(aliases)},
              **{f"principal_{i}": mappings[a] for i, a in enumerate(aliases)}}
    return {"warehouse_id": "0123456789abcdef", "sections": rendered(mappings=mappings), "params": params,
            "telemetry_schema": f"{CATALOG}.{TELEMETRY}", "column_tags": column_tags(),
            "identity_mapping_table": f"{CATALOG}.{GOV}.identity_mapping", "identity_mappings": dict(mappings)}


def information_schema(coverage=COVERAGE):
    info = {(TELEMETRY, TABLES[kind].split(".")[2]): [(col, c["type"]) for col, c in spec_["columns"].items()]
            for kind, spec_ in coverage["reader_tables"].items()}
    info[(TELEMETRY, "agent_otel_metrics")] = [("name", "string")]
    return info


class Rendering(unittest.TestCase):
    TEMPLATES = ("identity_mapping", "row_filter", "masks", "policy_row_filter", "policy_mask")

    def test_only_plain_interpolation_and_every_variable_is_used(self):
        used = set()
        for name in self.TEMPLATES:
            text = (MODULE / "sql" / f"{name}.sql.tftpl").read_text()
            self.assertNotIn("%{", text)
            used |= set(re.findall(r"\$\{([^}]*)\}", text))
        self.assertEqual(used, set(template_vars()) | {"mask_class"}, "template variables and main.tf template_vars must match exactly")

    @unittest.skipUnless(shutil.which("terraform"), "needs terraform for templatefile() parity")
    def test_python_render_matches_terraform_templatefile_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "vars.json").write_text(json.dumps(template_vars()))
            Path(tmp, "main.tf").write_text(f'''
locals {{
  v   = jsondecode(file("${{path.module}}/vars.json"))
  sql = "{MODULE}/sql"
}}
output "sql" {{
  value = concat(
    [for n in ["identity_mapping", "row_filter", "masks"] : templatefile("${{local.sql}}/${{n}}.sql.tftpl", local.v)],
    [join("\\n", concat(
      [templatefile("${{local.sql}}/policy_row_filter.sql.tftpl", local.v)],
      [for c in {json.dumps(MASK_CLASSES)} : templatefile("${{local.sql}}/policy_mask.sql.tftpl", merge(local.v, {{ mask_class = c }}))],
    ))],
  )
}}
''')
            env = {"PATH": os.environ["PATH"], "HOME": tmp, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
            for cmd in (["init", "-backend=false", "-input=false"], ["apply", "-auto-approve", "-input=false"]):
                proc = subprocess.run(["terraform", *cmd, "-no-color"], cwd=tmp, env=env, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            out = subprocess.run(["terraform", "output", "-json", "sql"], cwd=tmp, env=env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(out.stdout), [section["sql"] for section in rendered()])


class PolicyStructure(unittest.TestCase):
    def setUp(self):
        self.functions, self.policies = ddl.expected_objects({"sections": rendered()})

    def test_owned_functions_and_policies(self):
        self.assertEqual(sorted(self.functions), sorted(f"{CATALOG}.{GOV}.{name}" for name in FUNCTIONS))
        self.assertEqual(sorted(self.policies), sorted(["uc_traces_trace_visibility", *(f"uc_traces_mask_{cls}" for cls in MASK_CLASSES)]))
        self.assertIn(f'function_names" {{\n  description = "Fully qualified policy functions owned by this module."\n  value       = {{ for f in {json.dumps(list(FUNCTIONS))}',
                      (MODULE / "outputs.tf").read_text(), "outputs.tf lists exactly the rendered functions")

    def test_one_row_filter_and_exactly_one_type_correct_mask_per_class(self):
        filters = [p for p in self.policies.values() if p["type"] == "POLICY_TYPE_ROW_FILTER"]
        self.assertEqual(len(filters), 1)
        self.assertIn("'trace_id'", filters[0]["match"])
        masks = {re.search(r"'([a-z_]+)'\)$", p["match"]).group(1): p for p in self.policies.values() if p["type"] == "POLICY_TYPE_COLUMN_MASK"}
        self.assertEqual(sorted(masks), sorted(MASK_CLASSES), "one mask policy per class; trace_id and structural stay unmasked")
        types = {**ddl.CLASS_TYPES, **COVERAGE["mask_types"]}
        for cls, policy in masks.items():
            self.assertEqual(policy["function"], f"{CATALOG}.{GOV}.mask_{cls}")
            self.assertEqual(self.functions[policy["function"]]["returns"], ddl.normalize_type(types[cls]), cls)

    def test_only_the_ingest_principal_is_exempt_and_policies_stay_on_the_schema(self):
        for name, p in self.policies.items():
            self.assertEqual(p["except"], [INGEST], name)
            self.assertEqual(p["to"], ["account users"], name)
            self.assertEqual(p["schema"], f"{CATALOG}.{TELEMETRY}", name)
            self.assertTrue(p["function"].startswith(f"{CATALOG}.{GOV}."), "policy functions live outside the policy scope")

    def test_identity_mapping_values_are_parameters_not_sql_text(self):
        merge = statements()["identity_mapping_reconcile"]
        for principal in MAPPINGS.values():
            self.assertNotIn(principal, merge)
        self.assertEqual(len(re.findall(r":principal_\d+", merge)), len(MAPPINGS))
        self.assertIn("WHEN NOT MATCHED BY SOURCE AND dst.source_namespace = :source_namespace", merge)

    def test_lookup_tables_are_only_read_from_the_governance_schema(self):
        tables = [name for pair in re.findall(r"FROM (\S+)|JOIN (\S+)", statements()["function_can_read_trace"]) for name in pair if name]
        self.assertEqual(sorted(tables), [f"{CATALOG}.{GOV}.identity_mapping", f"{CATALOG}.{GOV}.trace_access"])

    def test_every_mask_branches_on_audience_and_nothing_else_reads_group_membership(self):
        sql = statements()
        for label, text in sql.items():
            if label.startswith("function_") and label != "function_audience":
                self.assertNotIn("is_account_group_member", text, label)
        for cls in ("text", "attributes", "log_body", "events", "links", "status", "resource", "scope"):
            self.assertIn(f"{CATALOG}.{GOV}.audience()", sql[f"function_mask_{cls}"], cls)


class CountIf:
    """Databricks count_if() for SQLite: the number of rows whose argument is true."""

    def __init__(self):
        self.n = 0

    def step(self, value):
        self.n += bool(value)

    def finalize(self):
        return self.n


class FourAxes(unittest.TestCase):
    """The rendered audience() and can_read_trace() bodies, executed by SQLite over one ledger."""

    # trace -> (owner alias, compartment, sensitivity, release_state); every trace but the first two must
    # stay hidden from non-admins, each for exactly one reason.
    LEDGER = {
        "alice-open": ("alice", "general", "ordinary", "published"),
        "bob-open": ("bob", "general", "ordinary", "published"),
        "executive": ("alice", "executive", "ordinary", "published"),
        "compartment-null": ("alice", None, "ordinary", "published"),
        "restricted": ("alice", "general", "restricted", "published"),
        "sensitivity-unknown": ("alice", "general", "public", "published"),
        "pending": ("alice", "general", "ordinary", "pending"),
        "withheld": ("alice", "general", "ordinary", "withheld"),
        "unmapped-owner": ("mallory", "general", "ordinary", "published"),
        "disabled-owner": ("dave", "general", "ordinary", "published"),
        "ambiguous-owner": ("erin", "general", "ordinary", "published"),
    }
    EVERY_TRACE = (*LEDGER, "other-destination", "duplicated", "conflicting", "never-ingested")

    def setUp(self):
        sql = statements(identity_mapping_table="identity_mapping", trace_access_table="trace_access", governance_schema="gov")
        body = lambda label: ddl.FUNCTION_DDL.match(sql[label]).group(4)  # noqa: E731
        self.audience = body("function_audience")
        self.can_read = body("function_can_read_trace").replace("gov.audience()", f"({self.audience})").replace("p_trace_id", ":trace_id")
        self.groups, self.user = set(), ""
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.create_function("is_account_group_member", 1, lambda group: group in self.groups)
        self.db.create_function("session_user", 0, lambda: self.user)
        self.db.create_aggregate("count_if", 1, CountIf)
        self.db.execute("CREATE TABLE identity_mapping (source_namespace, source_author_key, account_principal, enabled)")
        self.db.execute(f"CREATE TABLE trace_access ({', '.join(tc.TRACE_ACCESS_COLUMNS)})")
        self.db.executemany("INSERT INTO identity_mapping VALUES ('claude_code', ?, ?, ?)", [
            ("alice", "alice@example.com", True), ("bob", "bob@example.com", True), ("dave", "dave@example.com", False),
            ("erin", "erin@example.com", True), ("erin", "erin.two@example.com", True)])
        for trace, (owner, *axes) in self.LEDGER.items():
            self.ledger_row(trace, owner, *axes)
        self.ledger_row("other-destination", "alice", "general", "ordinary", "published", prefix="otel_traces.telemetry.other")
        for release_state in ("published", "published"):
            self.ledger_row("duplicated", "alice", "general", "ordinary", release_state)
        for release_state in ("published", "withheld"):  # one row says readable, the other does not
            self.ledger_row("conflicting", "alice", "general", "ordinary", release_state)

    def ledger_row(self, trace, owner, compartment, sensitivity, release_state, prefix=PREFIX):
        self.db.execute("INSERT INTO trace_access VALUES (?, ?, 'claude_code', ?, ?, ?, ?, ?)",
                        (prefix, trace, owner, f"session-{trace}", compartment, sensitivity, release_state))

    def visible(self, user, *groups):
        self.user, self.groups = user, set(groups)
        return {t for t in self.EVERY_TRACE if self.db.execute(f"SELECT {self.can_read}", {"trace_id": t}).fetchone()[0]}

    def test_audience_is_admin_then_coach_then_owner(self):
        for groups, want in (((), "owner"), (("trace_coach",), "coach"), (("trace_admin",), "admin"), (("trace_admin", "trace_coach"), "admin")):
            self.groups = set(groups)
            self.assertEqual(self.db.execute(f"SELECT {self.audience}").fetchone()[0], want)

    def test_admin_reads_every_trace_whatever_its_axes(self):
        self.assertEqual(self.visible("root@example.com", "trace_admin"), set(self.EVERY_TRACE))

    def test_coach_reads_every_owners_general_ordinary_published_traces_only(self):
        self.assertEqual(self.visible("coach@example.com", "trace_coach"), {"alice-open", "bob-open"})

    def test_owner_reads_only_their_own_general_ordinary_published_traces(self):
        self.assertEqual(self.visible("alice@example.com"), {"alice-open"})
        self.assertEqual(self.visible("BOB@example.com"), {"bob-open"}, "principals compare case-insensitively")

    def test_everyone_else_reads_nothing(self):
        for user in ("mallory@example.com", "dave@example.com", "erin@example.com", "erin.two@example.com", ""):
            self.assertEqual(self.visible(user), set(), user)

    def test_each_axis_denies_on_its_own(self):
        """Moving exactly one axis of a readable trace off its open value hides it from coach and owner."""
        for column, open_value, closed in (("compartment", "general", ("executive", "client", "secrets", "personal", "", None)),
                                           ("sensitivity", "ordinary", ("restricted", "", None)),
                                           ("release_state", "published", ("pending", "withheld", "", None))):
            for value in closed:
                self.db.execute(f"UPDATE trace_access SET {column} = ? WHERE otel_trace_id = 'bob-open'", (value,))
                with self.subTest(column=column, value=value):
                    self.assertNotIn("bob-open", self.visible("bob@example.com"))
                    self.assertNotIn("bob-open", self.visible("coach@example.com", "trace_coach"))
                    self.assertIn("bob-open", self.visible("root@example.com", "trace_admin"))
            self.db.execute(f"UPDATE trace_access SET {column} = ? WHERE otel_trace_id = 'bob-open'", (open_value,))


class ScalarMasks(unittest.TestCase):
    """mask_text and mask_log_body, executed by SQLite for each audience.

    audience(), scrub_credentials() and redact_paths() are registered from their tested counterparts, and the
    STRING and VARIANT casts read as TEXT; which audience gets which treatment is the rendered SQL's own CASE."""

    def setUp(self):
        sql = statements(governance_schema="gov")
        self.bodies = {name: re.sub(r"\bv\b", ":v", ddl.FUNCTION_DDL.match(sql[f"function_{name}"]).group(4).replace("gov.", ""))
                       .replace("AS VARIANT", "AS TEXT").replace("AS STRING", "AS TEXT") for name in ("mask_text", "mask_log_body")}
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.create_function("audience", 0, lambda: self.audience)
        self.db.create_function("scrub_credentials", 1, tc.scrub_credentials)
        self.db.create_function("redact_paths", 1, tc.redact_paths)

    def masked(self, mask, audience, value):
        self.audience = audience
        return self.db.execute(f"SELECT {self.bodies[mask]}", {"v": value}).fetchone()[0]

    def test_admin_sees_the_original_owner_a_scrubbed_and_coach_a_redacted_or_withheld_value(self):
        text = "Bearer fixture.token-value from /Users/example/work"
        expected = {
            "mask_text": {"admin": text, "owner": "Bearer [REDACTED] from /Users/example/work", "coach": "Bearer [REDACTED] from [HOME_PATH]"},
            "mask_log_body": {"admin": text, "owner": "Bearer [REDACTED] from /Users/example/work", "coach": tc.COACH_MARKER},
        }
        for mask, by_audience in expected.items():
            for audience, want in by_audience.items():
                with self.subTest(mask=mask, audience=audience):
                    self.assertEqual(self.masked(mask, audience, text), want)
                    self.assertIsNone(self.masked(mask, audience, None), "NULL stays NULL")


def sql_literals(text):
    return re.findall(r"r'((?:[^'\\]|\\.)*)'", text)


class RegexParity(unittest.TestCase):
    """The SQL functions and the Python reference carry the same regular expressions, character for character."""

    def test_scrubbers_use_the_reference_patterns_in_the_reference_order(self):
        sql = statements()
        self.assertEqual(sql_literals(sql["function_scrub_credentials"]), [p.pattern for p in (
            tc.SCRUB_KEY_OR_ENCODED, tc.SCRUB_MULTILINE, tc.SCRUB_KEYWORD, tc.SCRUB_ASSIGNMENT, tc.SCRUB_BEARER, tc.SCRUB_TOKEN)])
        self.assertEqual(sql_literals(sql["function_redact_paths"]), [tc.REDACT_HOME.pattern, tc.REDACT_EMAIL.pattern])
        for marker in (tc.KEY_MARKER, tc.FIELD_MARKER, tc.ASSIGNMENT_MARKER, tc.BEARER_MARKER, tc.TOKEN_MARKER):
            self.assertIn(f"'{marker}'", sql["function_scrub_credentials"])
        for marker in (tc.HOME_MARKER, tc.EMAIL_MARKER):
            self.assertIn(f"'{marker}'", sql["function_redact_paths"])
        self.assertEqual(sql["function_mask_attributes"].count(f"'{tc.COACH_MARKER}'") + sql["function_mask_log_body"].count(f"'{tc.COACH_MARKER}'"), 2)

    def test_classifiers_use_the_reference_patterns(self):
        sql = statements()
        self.assertEqual(sql_literals(sql["function_classify_sensitivity"]), [tc.SECRET_MATERIAL.pattern])
        self.assertEqual(re.findall(r"WHEN v RLIKE r'(.*)' THEN '([a-z_]+)'", sql["function_classify_compartment"]),
                         [(pattern.pattern, name) for name, pattern in tc.compile_compartment_rules()])
        self.assertEqual(json.loads((MODULE / "compartments.json").read_text())["rules"], tc.DEFAULT_COMPARTMENT_RULES)

    def test_custom_compartment_rules_render_in_name_order_and_replace_the_defaults(self):
        rules = {"personal": r"(?i)scope:private", "executive": r"(?i)board[\s_-]*pack"}
        cases = re.findall(r"WHEN v RLIKE r'(.*)' THEN '([a-z_]+)'", statements(rules=rules)["function_classify_compartment"])
        self.assertEqual(cases, [(rules["executive"], "executive"), (rules["personal"], "personal")])
        self.assertEqual([name for name, _ in tc.compile_compartment_rules(rules)], ["executive", "personal"])


class Coverage(unittest.TestCase):
    def test_both_profiles_are_consistent_and_share_the_physical_columns(self):
        for name, profile in PROFILES.items():
            self.assertEqual(list(ddl.coverage_problems(profile)), [], name)
        self.assertEqual(PROFILES["mlflow"]["reader_tables"], PROFILES["claude_code"]["reader_tables"])
        self.assertEqual(PROFILES["mlflow"]["mask_types"], PROFILES["claude_code"]["mask_types"])
        self.assertEqual((PROFILES["mlflow"]["admin_only_tables"], PROFILES["claude_code"]["admin_only_tables"]), (["metrics", "annotations"], ["metrics"]))

    def test_vocabularies_are_the_same_in_the_contract_the_helper_and_the_module(self):
        main_tf = (MODULE / "main.tf").read_text()
        self.assertEqual(ddl.PAYLOAD_CLASSES, tc.PAYLOAD_CLASSES)
        for local, values in (("payload_classes", tc.PAYLOAD_CLASSES), ("coach_masked_classes", tc.COACH_MASKED_CLASSES), ("mask_classes", MASK_CLASSES)):
            self.assertRegex(main_tf, rf"\n  {local}\s+= {re.escape(json.dumps(list(values)))}\n")
        self.assertEqual(set(ddl.CLASS_TYPES) | set(COVERAGE["mask_types"]), {*ddl.UNMASKED_CLASSES, *MASK_CLASSES})
        used = {c["sensitivity"] for t in COVERAGE["reader_tables"].values() for c in t["columns"].values()} | set(COVERAGE["attribute_sensitivity"].values())
        self.assertEqual(used, set(tc.PAYLOAD_CLASSES), "the claude_code profile exercises every payload class")

    def test_payload_attribute_keys_are_what_a_coach_never_sees(self):
        masked = lambda profile: {k for k, cls in profile["attribute_sensitivity"].items() if cls in tc.COACH_MASKED_CLASSES}  # noqa: E731
        self.assertEqual(masked(PROFILES["claude_code"]), {"error", "prompt", "tool_parameters", "tool_result"})
        self.assertEqual(masked(PROFILES["mlflow"]), {"mlflow.spanInputs", "mlflow.spanOutputs"})
        self.assertIn("array('error', 'prompt', 'tool_parameters', 'tool_result')", statements()["function_mask_attributes"])

    def test_each_broken_invariant_is_named(self):
        def broken(mutate):
            profile = copy.deepcopy(COVERAGE)
            mutate(profile, profile["reader_tables"]["spans"]["columns"])
            return "\n".join(ddl.coverage_problems(profile))

        cases = {
            "spans.name: unknown sensitivity": lambda p, c: c["name"].update(sensitivity="public"),
            "spans.kind: prompt_payload data needs a mask class": lambda p, c: c["kind"].update(sensitivity="prompt_payload"),
            "spans.name: unknown mask class": lambda p, c: c["name"].update({"class": "free_text"}),
            "spans.status: type differs from the one type of mask class status": lambda p, c: c["status"].update(type="string"),
            "spans.trace_id: type differs from the one type of mask class trace_id": lambda p, c: c["trace_id"].update(type="binary"),
            "spans: needs exactly one trace_id column": lambda p, c: c["span_id"].update({"class": "trace_id"}),
            "attribute prompt: unknown sensitivity": lambda p, c: p["attribute_sensitivity"].update(prompt="payload"),
        }
        for message, mutate in cases.items():
            with self.subTest(message=message):
                self.assertIn(message, broken(mutate))


class Describe(unittest.TestCase):
    def run_describe(self, info, coverage=COVERAGE):
        return ddl.describe(Api(FakeCatalog(information_schema=info, pending_polls=0)),
                            {"warehouse_id": "0123456789abcdef", "tables": json.dumps({**TABLES, "annotations": None}), "coverage": json.dumps(coverage)})

    def test_exact_coverage_passes_with_a_stable_revision(self):
        first, second = self.run_describe(information_schema()), self.run_describe(information_schema())
        self.assertEqual(first["coverage_revision"], second["coverage_revision"])
        self.assertEqual(json.loads(first["tables"]), ["logs", "metrics", "spans"], "three tables, no annotations")

    def test_unknown_missing_and_retyped_columns_block_grants(self):
        spans = information_schema()[(TELEMETRY, "agent_otel_spans")]
        cases = {
            "spans.debug_payload: column not covered": spans + [("debug_payload", "string")],
            "spans.events: covered column absent": [c for c in spans if c[0] != "events"],
            "spans.status: type differs": [(c, "string" if c == "status" else t) for c, t in spans],
        }
        for message, cols in cases.items():
            with self.subTest(message=message), self.assertRaises(ddl.DdlError) as caught:
                self.run_describe({**information_schema(), (TELEMETRY, "agent_otel_spans"): cols})
            self.assertIn(message, str(caught.exception))
            self.assertIn("reader grants stay blocked", str(caught.exception))

    def test_an_inconsistent_profile_fails_before_any_statement_runs(self):
        profile = copy.deepcopy(COVERAGE)
        profile["reader_tables"]["logs"]["columns"]["body"]["class"] = "structural"
        cat = FakeCatalog(information_schema=information_schema(), pending_polls=0)
        with self.assertRaises(ddl.DdlError) as caught:
            ddl.describe(Api(cat), {"warehouse_id": "0123456789abcdef", "tables": json.dumps(TABLES), "coverage": json.dumps(profile)})
        self.assertIn("logs.body: prompt_payload data needs a mask class", str(caught.exception))
        self.assertEqual(cat.statements, [])


class ApplyVerify(unittest.TestCase):
    def setUp(self):
        self.cat = FakeCatalog(column_tags=column_tags())
        self.api = Api(self.cat)
        self.sleep = patch.object(ddl.time, "sleep").start()
        self.addCleanup(patch.stopall)
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def verify(self, b=None):
        return ddl.verify(self.api, {"bundle": json.dumps(b or bundle())})

    def test_apply_polls_every_statement_and_runs_checks_last(self):
        done = ddl.apply(self.api, bundle(), sleep=self.sleep)
        labels = list(statements())
        self.assertEqual(done, [l for l in labels if not l.startswith("check_")] + [l for l in labels if l.startswith("check_")])
        self.assertEqual([l for l in done if l.startswith("check_")], [
            "check_identity_mapping_unambiguous", "check_row_filter_fails_closed", "check_classifier_and_scrubber_acceptance"])
        self.assertEqual(self.sleep.call_count, 2 * len(done), "PENDING then RUNNING before SUCCEEDED, for every statement")
        merge_params = next(p for s, p in self.cat.statements if s.startswith("MERGE INTO"))
        self.assertEqual(set(merge_params), {"source_namespace", "alias_0", "alias_1", "alias_2", "principal_0", "principal_1", "principal_2"})
        create_fn_params = next(p for s, p in self.cat.statements if s.startswith("CREATE OR REPLACE FUNCTION"))
        self.assertEqual(create_fn_params, {}, "only referenced parameters are sent")

    def test_healthy_readback_verifies(self):
        ddl.apply(self.api, bundle(), sleep=self.sleep)
        out = self.verify()
        self.assertEqual((out["functions"], out["policies"], out["column_tags"]), ("14", "9", "65"))

    def test_definition_drift_missing_policy_foreign_policy_and_tags_are_each_detected(self):
        ddl.apply(self.api, bundle(), sleep=self.sleep)
        mutations = {
            "function otel_traces.governance.mask_text: definition differs": lambda c: c.functions.__setitem__(f"{CATALOG}.{GOV}.mask_text", "v"),
            "function otel_traces.governance.classify_sensitivity: definition differs": lambda c: c.functions.__setitem__(
                f"{CATALOG}.{GOV}.classify_sensitivity", c.functions[f"{CATALOG}.{GOV}.classify_sensitivity"].replace("'restricted'", "'ordinary'")),
            "policy uc_traces_mask_links: missing": lambda c: c.policies.pop("uc_traces_mask_links"),
            "not owned by this deployment": lambda c: c.policies.__setitem__("someone_elses_filter", {
                **c.policies["uc_traces_trace_visibility"], "name": "someone_elses_filter"}),
            "policy uc_traces_trace_visibility: except differs": lambda c: c.policies["uc_traces_trace_visibility"].__setitem__("except_principals", []),
            "column tag uc_traces_class on agent_otel_spans.attributes: expected attributes, found none": lambda c: c.column_tags["uc_traces_class"].pop("agent_otel_spans.attributes"),
            "column tag uc_traces_sensitivity on agent_otel_logs.body: expected prompt_payload, found metadata": lambda c: c.column_tags["uc_traces_sensitivity"].__setitem__("agent_otel_logs.body", "metadata"),
            "identity mapping": lambda c: c.identity.__setitem__("carol", ("someone@example.com", True)),
        }
        for message, mutate in mutations.items():
            with self.subTest(message=message):
                snapshot = copy.deepcopy((self.cat.functions, self.cat.policies, self.cat.column_tags, self.cat.identity))
                mutate(self.cat)
                with self.assertRaises(ddl.DdlError) as caught:
                    self.verify()
                self.assertIn(message, str(caught.exception))
                self.assertIn("-replace=module.abac.terraform_data.policy_sql", str(caught.exception))
                self.cat.functions, self.cat.policies, self.cat.column_tags, self.cat.identity = snapshot

    def test_repaired_drift_verifies_again(self):
        ddl.apply(self.api, bundle(), sleep=self.sleep)
        self.cat.functions[f"{CATALOG}.{GOV}.can_read_trace"] = "true"
        with self.assertRaises(ddl.DdlError):
            self.verify()
        ddl.apply(self.api, bundle(), sleep=self.sleep)
        self.assertEqual(self.verify()["policies"], "9")

    def test_partial_apply_stops_at_the_failure_and_is_detected(self):
        self.cat.fail_on = lambda s: "FUNCTION otel_traces.governance.mask_events" in s
        with self.assertRaises(ddl.DdlError) as caught:
            ddl.apply(self.api, bundle(), sleep=self.sleep)
        msg = str(caught.exception)
        self.assertIn("partial apply", msg)
        self.assertNotIn("SENTINEL", msg)
        self.assertFalse(any(s.startswith("CREATE OR REPLACE POLICY") for s, _ in self.cat.statements), "stops before any policy")
        self.cat.fail_on = None
        with self.assertRaises(ddl.DdlError) as caught:
            self.verify()
        self.assertIn("missing", str(caught.exception))

    def test_removed_mapping_is_disabled_and_identity_changes_need_no_replay(self):
        ddl.apply(self.api, bundle(), sleep=self.sleep)
        smaller = {k: v for k, v in MAPPINGS.items() if k != "carol"}
        ddl.apply(self.api, bundle(smaller), sleep=self.sleep)
        self.assertEqual(self.cat.identity["carol"][1], False)
        self.assertEqual(self.verify(bundle(smaller))["policies"], "9")

    def test_unbound_parameters_are_refused_before_submission_and_colons_in_literals_are_not_parameters(self):
        st = ddl.Statements(self.api, "0123456789abcdef", sleep=self.sleep)
        with self.assertRaises(ddl.DdlError):
            st.run("x", "SELECT :missing")
        self.assertEqual(self.cat.statements, [])
        st.run("y", "SELECT 'scope:private' RLIKE r'(?i)scope:private' AS ok")
        self.assertEqual(self.cat.statements[-1][1], {})

    def test_failed_verify_fails_the_external_read_that_gates_reader_grants(self):
        ddl.apply(self.api, bundle(), sleep=self.sleep)
        self.cat.policies.pop("uc_traces_trace_visibility")
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(ddl, "make_api", return_value=self.api), \
             patch.object(ddl.sys, "stdin", io.StringIO(json.dumps({"bundle": json.dumps(bundle())}))), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(ddl.main(["verify"]), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("reader grants stay blocked", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
