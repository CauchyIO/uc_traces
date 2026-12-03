"""The governance contract: deterministic IDs, classifiers, reference scrubbers and the monotonic ledger merge.

The merge rules are SQL, so SQLite evaluates the exact expressions the loader submits (CASE, IN and NULL logic
are standard). Spark itself is not involved; the MERGE statement around them is only checked as text.
"""
import itertools
import re
import sqlite3
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import trace_contract as tc  # noqa: E402


class Ids(unittest.TestCase):
    def test_ids_are_deterministic_namespaced_and_well_formed(self):
        first = tc.session_trace_id("session-1")
        self.assertEqual(first, tc.session_trace_id("session-1"))
        self.assertTrue(tc.is_trace_id(first))
        self.assertNotEqual(first, tc.session_trace_id("session-2"))
        self.assertNotEqual(first, tc.session_trace_id("session-1", namespace="another/v1"))
        self.assertEqual(len(tc.stable_hex("span", 1, "name", length=64)), 64)

    def test_a_namespace_is_a_path_of_leading_parts(self):
        """So a deployment that derived IDs under an older namespace can keep them by naming it."""
        self.assertEqual(tc.stable_hex("b", "c", length=32, namespace="x/a"), tc.stable_hex("a", "b", "c", length=32, namespace="x"))

    def test_trace_ids_and_qualified_names_are_validated(self):
        for bad in ("0" * 32, "A1" * 16, "a1" * 15, None):
            self.assertFalse(tc.is_trace_id(bad), bad)
        self.assertEqual(tc.check_qualified("otel_traces.governance.trace_access"), "otel_traces.governance.trace_access")
        for bad in ("trace_access", "a.b", "a.b.c.d", "a.b.c; DROP TABLE x", "A.b.c", None):
            with self.subTest(name=bad), self.assertRaises(ValueError):
                tc.check_qualified(bad)


class Classifiers(unittest.TestCase):
    def test_default_compartments(self):
        cases = {
            "": "general",
            "refactor the parser": "general",
            "/repo/src/main.py": "general",
            "the environment is ready": "general",
            "scope:private": "personal",
            '{"scope": "private"}': "personal",
            "cat /repo/.env.production": "secrets",
            "open ~/.ssh/config": "secrets",
            "/home/example/.ssh/id_ed25519": "secrets",
            "deploy/certs/server.pem": "secrets",
            "C:\\work\\client.pfx": "secrets",
            "read .aws/credentials": "secrets",
            "config/secrets.yaml": "secrets",
        }
        for text, want in cases.items():
            self.assertEqual(tc.classify_compartment([text]), want, text)

    def test_any_text_of_a_trace_restricts_it_and_rules_apply_in_name_order(self):
        self.assertEqual(tc.classify_compartment(["plain", "also plain", "scope=private"]), "personal")
        self.assertEqual(tc.classify_compartment(["scope:private and .env"]), "personal", "personal sorts before secrets")
        self.assertEqual(tc.classify_compartment([]), "general")

    def test_deployment_rules_replace_the_defaults(self):
        rules = tc.compile_compartment_rules({"executive": r"(?i)board[\s_-]*pack", "client": r"(?i)\bengagement\b"})
        self.assertEqual(tc.classify_compartment(["the Board Pack for June"], rules), "executive")
        self.assertEqual(tc.classify_compartment(["engagement letter and board-pack"], rules), "client")
        self.assertEqual(tc.classify_compartment(["cat .env"], rules), "general", "the defaults are gone unless repeated")

    def test_rules_that_cannot_be_rendered_into_sql_are_refused(self):
        for rules in ({"general": "x"}, {"Executive": "x"}, {"two words": "x"}, {"client": ""}, {"client": "it's"}, {"client": "a\nb"}):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                tc.compile_compartment_rules(rules)

    def test_private_key_material_makes_a_trace_restricted(self):
        self.assertEqual(tc.classify_sensitivity(["notes", "-----BEGIN EXAMPLE PRIVATE KEY-----"]), "restricted")
        self.assertEqual(tc.classify_sensitivity(["-----begin openssh private key-----"]), "restricted")
        self.assertEqual(tc.classify_sensitivity(["-----BEGIN CERTIFICATE-----", "a private key is needed"]), "ordinary")


class Scrubbers(unittest.TestCase):
    def test_every_synthetic_canary_is_removed(self):
        for canary in tc.SYNTHETIC_CANARIES:
            scrubbed = tc.scrub_credentials(f"note: {canary} end")
            self.assertNotIn(canary, scrubbed)
            self.assertNotIn(canary.split("=")[-1].split(" ", 1)[-1], scrubbed, "the secret part is gone, not just the label")

    def test_the_acceptance_cases_the_warehouse_also_asserts(self):
        self.assertNotIn("fixture.token-value", tc.scrub_credentials("Bearer fixture.token-value"))
        self.assertNotIn("two words", tc.scrub_credentials('{"client_secret":"fixture two words"}'))
        self.assertNotIn("fixture-value", tc.scrub_credentials("export ORDINARY_NAME=fixture-value"))
        self.assertNotIn("/Users/example", tc.redact_paths("/Users/example/private/work"))

    def test_whole_value_replacement_for_key_material_and_multiline_credentials(self):
        self.assertEqual(tc.scrub_credentials("-----BEGIN EXAMPLE PRIVATE KEY-----\nabc"), tc.KEY_MARKER)
        self.assertEqual(tc.scrub_credentials("payload \\u0041 escaped"), tc.KEY_MARKER)
        self.assertEqual(tc.scrub_credentials("line one\npassword: hunter2\nline three"), tc.FIELD_MARKER)
        self.assertEqual(tc.scrub_credentials("line one\nline two"), "line one\nline two")

    def test_ordinary_text_passes_and_none_stays_none(self):
        self.assertEqual(tc.scrub_credentials("ran 12 tests in 3s"), "ran 12 tests in 3s")
        self.assertIsNone(tc.scrub_credentials(None))
        self.assertIsNone(tc.redact_paths(None))

    def test_coach_redaction_of_paths_and_addresses(self):
        self.assertEqual(tc.redact_paths("edited /home/example/work/app.py, then mailed alice@example.com"),
                         f"edited {tc.HOME_MARKER}, then mailed {tc.EMAIL_MARKER}")
        self.assertEqual(tc.redact_paths("C:\\Users\\example\\notes.txt"), tc.HOME_MARKER)
        self.assertEqual(tc.redact_paths("/repo/src/main.py"), "/repo/src/main.py")


class LedgerMerge(unittest.TestCase):
    """MERGE_RULES, evaluated by SQLite for one stored row (dst) and one new observation (src)."""

    BASE = {"destination_prefix": "otel_traces.telemetry.agent", "otel_trace_id": "a1" * 16, "source_namespace": "claude_code",
            "source_author_key": "alice", "session_key": "session-1", "compartment": "general", "sensitivity": "ordinary",
            "release_state": "published"}

    def merged(self, dst=None, src=None):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        columns = ", ".join(tc.TRACE_ACCESS_COLUMNS)
        for table, row in (("dst", {**self.BASE, **(dst or {})}), ("src", {**self.BASE, **(src or {})})):
            db.execute(f"CREATE TABLE {table} ({columns})")
            db.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(tc.TRACE_ACCESS_COLUMNS))})", [row[c] for c in tc.TRACE_ACCESS_COLUMNS])
        select = ", ".join(f"{rule} AS {column}" for column, rule in tc.MERGE_RULES.items())
        return dict(zip(tc.MERGE_RULES, db.execute(f"SELECT {select} FROM dst, src").fetchone()))

    def test_release_state_only_moves_right_along_the_lattice(self):
        for dst, src in itertools.product(tc.RELEASE_STATES, repeat=2):
            want = max(dst, src, key=tc.RELEASE_STATES.index)
            self.assertEqual(self.merged({"release_state": dst}, {"release_state": src})["release_state"], want, (dst, src))

    def test_restricted_sensitivity_is_absorbing(self):
        for dst, src in itertools.product(tc.SENSITIVITIES, repeat=2):
            want = "restricted" if "restricted" in (dst, src) else "ordinary"
            self.assertEqual(self.merged({"sensitivity": dst}, {"sensitivity": src})["sensitivity"], want, (dst, src))

    def test_a_restricted_compartment_never_returns_to_general(self):
        self.assertEqual(self.merged({"compartment": "general"}, {"compartment": "secrets"})["compartment"], "secrets")
        self.assertEqual(self.merged({"compartment": "secrets"}, {"compartment": "general"})["compartment"], "secrets")
        self.assertEqual(self.merged({"compartment": "executive"}, {"compartment": "secrets"})["compartment"], "executive", "the first label sticks")
        self.assertEqual(self.merged()["compartment"], "general")

    def test_a_value_outside_the_vocabulary_is_never_merged_into_an_open_one(self):
        """NULL or an unknown label is denied by the row filter; no later batch may turn it into access."""
        for column, open_value in (("compartment", "general"), ("sensitivity", "ordinary"), ("release_state", "published")):
            for unknown in (None, "", "legacy"):
                self.assertEqual(self.merged({column: unknown}, {column: open_value})[column], unknown, (column, unknown))

    def test_an_owner_is_learned_once_and_never_replaced(self):
        self.assertEqual(self.merged({"source_author_key": "unknown"}, {"source_author_key": "bob"})["source_author_key"], "bob")
        self.assertEqual(self.merged({"source_author_key": "alice"}, {"source_author_key": "bob"})["source_author_key"], "alice")
        self.assertEqual(self.merged({"source_author_key": "alice"}, {"source_author_key": "unknown"})["source_author_key"], "alice")

    def test_a_placeholder_session_is_replaced_by_the_real_one(self):
        placeholder = self.BASE["otel_trace_id"]
        self.assertEqual(self.merged({"session_key": placeholder}, {"session_key": "session-9"})["session_key"], "session-9")
        self.assertEqual(self.merged({"session_key": "session-1"}, {"session_key": "session-9"})["session_key"], "session-1")

    def test_replaying_an_observation_changes_nothing(self):
        src = {"compartment": "secrets", "sensitivity": "restricted", "release_state": "withheld", "source_author_key": "bob"}
        once = self.merged({"source_author_key": "unknown"}, src)
        self.assertEqual(self.merged(once, src), once)

    def test_the_merge_statement_keys_on_the_trace_and_writes_every_ledger_column(self):
        sql = tc.merge_access_sql("otel_traces.governance.trace_access", "_staged")
        self.assertTrue(sql.startswith("MERGE INTO otel_traces.governance.trace_access AS dst\nUSING _staged AS src\n"))
        self.assertIn("ON dst.destination_prefix = src.destination_prefix AND dst.otel_trace_id = src.otel_trace_id", sql)
        for column, rule in tc.MERGE_RULES.items():
            self.assertIn(f"{column} = {rule}", sql)
        self.assertIn(f"INSERT ({', '.join(tc.TRACE_ACCESS_COLUMNS)})", sql)
        self.assertEqual(set(tc.MERGE_RULES) | {"destination_prefix", "otel_trace_id", "source_namespace"}, set(tc.TRACE_ACCESS_COLUMNS))
        with self.assertRaises(ValueError):
            tc.merge_access_sql("trace_access; DROP TABLE x", "_staged")

    def test_the_reference_deployment_declares_exactly_the_ledger_columns(self):
        declared = re.findall(r'\{ name = "([a-z_]+)", comment = ', (ROOT / "databricks.tf").read_text())
        self.assertEqual(tuple(declared), tc.TRACE_ACCESS_COLUMNS)


if __name__ == "__main__":
    unittest.main()
