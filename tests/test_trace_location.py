"""The trace-location bridge against an in-process workspace, through the CLI path, and under real Terraform.

The in-process service (tests/fake_workspace.py) implements experiment read, V5 location create/get/link and
UC table discovery. It is a fake: it proves the helper's protocol, error classes and state handling, not the
platform, which only a `terraform apply` against a workspace exercises.
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("uc_trace_location", ROOT / "modules/uc_trace_location/uc_trace_location.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

import sys  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fake_workspace import FakeWorkspace, bridge_adapter, stub_env, write_stub_cli  # noqa: E402

Q = {"profile": "", "host": "https://example.invalid", "experiment_id": "4242", "catalog": "otel_traces",
     "schema": "telemetry", "table_prefix": "agent", "warehouse_id": "0123456789abcdef"}
PREFIX = "otel_traces.telemetry.agent"


class InProcess(unittest.TestCase):
    def setUp(self):
        self.ws = FakeWorkspace()
        self.api = bridge_adapter(self.ws, bridge)
        self.sleep = patch.object(bridge.time, "sleep").start()
        self.addCleanup(patch.stopall)
        self.stderr = io.StringIO()
        self.enterContext(contextlib.redirect_stderr(self.stderr))

    def ensure(self):
        bridge.cmd_ensure(self.api, dict(Q))

    def test_fresh_binding_creates_links_and_discovers_four_tables(self):
        self.ensure()
        self.assertEqual([w[0] for w in self.ws.writes], ["create_location", "link"])
        out = bridge.cmd_discover(self.api, dict(Q))
        self.assertEqual({k: out[k] for k in ("spans", "logs", "metrics", "annotations")},
                         {k: f"{PREFIX}_otel_{k}" for k in ("spans", "logs", "metrics", "annotations")})
        self.assertEqual(out["prefix"], PREFIX)

    def test_plan_reads_perform_zero_writes(self):
        self.assertEqual(bridge.cmd_read(self.api, dict(Q))["status"], "unbound")
        self.ensure()
        before, calls = len(self.ws.writes), len(self.ws.state["calls"])
        self.assertEqual(bridge.cmd_read(self.api, dict(Q))["status"], "bound")
        bridge.cmd_discover(self.api, dict(Q))
        self.assertEqual(len(self.ws.writes), before)
        mutating = [c for c in self.ws.state["calls"][calls:] if c[0] == "post" and "search" not in c[1]]
        self.assertEqual(mutating, [])

    def test_healthy_reapply_and_adoption_of_a_matching_binding_write_nothing(self):
        self.ensure()
        writes = list(self.ws.writes)
        self.ensure()
        self.assertEqual(self.ws.writes, writes)
        self.assertIn("already bound", self.stderr.getvalue())

    def test_create_succeeds_then_link_times_out_after_applying(self):
        self.ws.fault("link", "timeout_after_apply")
        self.ensure()
        links = [w for w in self.ws.writes if w[0] == "link"]
        self.assertEqual(len(links), 1, "an ambiguous link must be read back before any retry")
        self.assertEqual(bridge.cmd_read(self.api, dict(Q))["status"], "bound")

    def test_ambiguous_create_is_retried_safely_because_create_is_create_or_get(self):
        self.ws.fault("create_location", "timeout_after_apply")
        self.ensure()
        self.assertEqual([w[0] for w in self.ws.writes], ["create_location", "link"])
        self.assertEqual(len(self.ws.state["locations"]), 1)

    def test_wrong_prefix_from_create_is_refused_before_linking(self):
        self.ws.fault("create_location", "wrong_prefix")
        with self.assertRaises(bridge.BridgeError) as caught:
            self.ensure()
        self.assertIn("different or missing uc_table_prefix", str(caught.exception))
        self.assertNotIn("link", [w[0] for w in self.ws.writes])

    def test_foreign_prefix_on_the_experiment_needs_an_operator_decision(self):
        self.ws.bind_foreign("other_catalog.telemetry.agent")
        for op in (bridge.cmd_read, bridge.cmd_discover):
            with self.subTest(op=op.__name__), self.assertRaises(bridge.BridgeError) as caught:
                op(self.api, dict(Q))
            self.assertIn("different trace location", str(caught.exception))
        with self.assertRaises(bridge.BridgeError):
            self.ensure()
        self.assertEqual(self.ws.writes, [])

    def test_populated_unbound_experiment_is_never_linked(self):
        self.ws.state["experiments"]["4242"]["traces"] = 3
        with self.assertRaises(bridge.BridgeError) as caught:
            self.ensure()
        self.assertIn("already holds traces", str(caught.exception))
        self.assertEqual(self.ws.writes, [])

    def test_missing_metrics_table_fails_discovery_after_bounded_retries(self):
        self.ws.state["skip_tables"] = ["metrics"]
        self.ensure()
        with self.assertRaises(bridge.BridgeError) as caught:
            bridge.cmd_discover(self.api, dict(Q))
        self.assertIn("metrics table", str(caught.exception))
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], list(bridge.RETRY_DELAYS))

    def test_table_propagation_delay_is_retried(self):
        self.ensure()
        self.ws.fault("table:spans", ["error", 404, "TABLE_DOES_NOT_EXIST"], times=2)
        out = bridge.cmd_discover(self.api, dict(Q))
        self.assertEqual(out["spans"], f"{PREFIX}_otel_spans")
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [1, 2])

    def test_permission_denial_is_its_own_class_and_not_retried(self):
        self.ws.fault("create_location", ["error", 403, "PERMISSION_DENIED"])
        with self.assertRaises(bridge.ApiError) as caught:
            self.ensure()
        self.assertEqual(caught.exception.kind, "permission denied")
        self.sleep.assert_not_called()

    def test_unsupported_route_is_its_own_class(self):
        self.ws.fault("create_location", ["error", 404, "ENDPOINT_NOT_FOUND"])
        with self.assertRaises(bridge.ApiError) as caught:
            self.ensure()
        self.assertEqual(caught.exception.kind, "unsupported route")
        self.assertFalse(caught.exception.missing)

    def test_throttling_is_retried_within_the_budget(self):
        self.ws.fault("create_location", ["error", 429, "RESOURCE_EXHAUSTED"], times=2)
        self.ensure()
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list[:2]], [1, 2])

    def test_absent_experiment_reads_as_absent_not_as_an_error(self):
        del self.ws.state["experiments"]["4242"]
        self.assertEqual(bridge.cmd_read(self.api, dict(Q))["status"], "experiment_absent")

    def test_unbound_experiment_fails_discovery_with_the_repair_command(self):
        with self.assertRaises(bridge.BridgeError) as caught:
            bridge.cmd_discover(self.api, dict(Q))
        self.assertIn("-replace=module.trace_location.terraform_data.binding", str(caught.exception))

    def test_host_mismatch_stops_before_any_api_call(self):
        q = dict(Q, host="https://another.invalid")
        with self.assertRaises(bridge.BridgeError) as caught:
            bridge.cmd_read(self.api, q)
        self.assertIn("host differs", str(caught.exception))
        self.assertEqual(self.ws.state["calls"], [])

    def test_identifiers_are_validated(self):
        for key, value in (("catalog", "Bad;Name"), ("experiment_id", "42 OR 1"), ("table_prefix", "a.b")):
            with self.subTest(key=key), self.assertRaises(bridge.BridgeError):
                bridge.cmd_read(self.api, dict(Q, **{key: value}))


class CliPath(unittest.TestCase):
    """The real `Cli` class against a stub executable: argv, profiles, exit codes and sanitized errors."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        write_stub_cli(self.tmp)
        self.state = self.tmp / "ws.json"
        FakeWorkspace().save(self.state)
        self.log = self.tmp / "argv.jsonl"
        self.env = patch.dict(os.environ, stub_env(self.tmp, self.state, FAKE_CLI_LOG=str(self.log)), clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_external_data_protocol_end_to_end(self):
        proc = subprocess.run([sys.executable, str(ROOT / "modules/uc_trace_location/uc_trace_location.py"), "read"],
                              input=json.dumps(Q), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["status"], "unbound")
        self.assertTrue(all(isinstance(v, str) for v in result.values()))

    def test_profile_is_argv_and_empty_profile_is_omitted(self):
        for profile in ("", "team's profile; $(touch injected)"):
            self.log.unlink(missing_ok=True)
            bridge.Cli(profile).call("get", "/api/2.0/mlflow/experiments/get?experiment_id=4242")
            argv = json.loads(self.log.read_text().splitlines()[-1])
            if profile:
                self.assertEqual(argv[-2:], ["-p", profile])
            else:
                self.assertNotIn("-p", argv)
        self.assertFalse((self.tmp / "injected").exists())

    def test_errors_never_echo_server_detail(self):
        with self.assertRaises(bridge.ApiError) as caught:
            bridge.Cli().call("get", "/api/2.0/mlflow/experiments/get?experiment_id=999")
        self.assertNotIn("SENTINEL", str(caught.exception))
        self.assertEqual(caught.exception.kind, "absent object")

    def test_ensure_through_environment_inputs(self):
        env = {"UC_TRACE_PROFILE": "", "UC_TRACE_HOST": Q["host"], "UC_TRACE_EXPERIMENT_ID": "4242",
               "UC_TRACE_CATALOG": "otel_traces", "UC_TRACE_SCHEMA": "telemetry", "UC_TRACE_TABLE_PREFIX": "agent",
               "UC_TRACE_WAREHOUSE_ID": "0123456789abcdef"}
        proc = subprocess.run([sys.executable, str(ROOT / "modules/uc_trace_location/uc_trace_location.py"), "ensure"],
                              env={**os.environ, **env}, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([w[0] for w in FakeWorkspace.load(self.state).writes], ["create_location", "link"])


def _plugin_dir():
    candidates = [os.environ.get("UC_TRACES_TF_PLUGIN_DIR"), str(ROOT / ".terraform" / "providers")]
    for c in candidates:
        if c and (Path(c) / "registry.terraform.io" / "hashicorp" / "external").is_dir():
            return c
    return None


@unittest.skipUnless(shutil.which("terraform") and _plugin_dir(),
                     "needs terraform and an initialized hashicorp/external provider (run terraform init or test_offline.sh)")
class TerraformDriftHarness(unittest.TestCase):
    """Real Terraform, real module, stub CLI: healthy second plan, drift, -replace repair, foreign prefix."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        bindir = self.tmp / "bin"
        bindir.mkdir()
        write_stub_cli(bindir)
        self.state = self.tmp / "ws.json"
        FakeWorkspace().save(self.state)
        shutil.copytree(ROOT / "modules" / "uc_trace_location", self.tmp / "modules" / "uc_trace_location")
        (self.tmp / "main.tf").write_text('''
module "trace_location" {
  source           = "./modules/uc_trace_location"
  workspace_host   = "https://example.invalid"
  experiment_id    = "4242"
  schema_id        = "otel_traces.telemetry"
  catalog_name     = "otel_traces"
  schema_name      = "telemetry"
  table_prefix     = "agent"
  sql_warehouse_id = "0123456789abcdef"
}
output "tables" { value = module.trace_location.otel_tables }
''')
        self.env = stub_env(bindir, self.state, TF_IN_AUTOMATION="1", CHECKPOINT_DISABLE="1",
                            TF_CLI_CONFIG_FILE=str(self.tmp / "none.tfrc"))
        (self.tmp / "none.tfrc").write_text("")
        self.tf("init", "-backend=false", "-input=false", f"-plugin-dir={_plugin_dir()}")

    def tf(self, *args, check=True):
        proc = subprocess.run(["terraform", *args, "-no-color"], cwd=self.tmp, env=self.env, capture_output=True, text=True)
        if check and proc.returncode not in (0,):
            self.fail(f"terraform {args[0]} failed:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}")
        return proc

    def test_bind_plan_drift_repair(self):
        self.tf("apply", "-auto-approve", "-input=false")
        ws = FakeWorkspace.load(self.state)
        self.assertEqual([w[0] for w in ws.writes], ["create_location", "link"])

        healthy = self.tf("plan", "-detailed-exitcode", "-input=false", check=False)
        self.assertEqual(healthy.returncode, 0, healthy.stdout + healthy.stderr)

        ws.unlink_out_of_band()
        ws.save(self.state)
        drifted = self.tf("plan", "-input=false", check=False)
        self.assertNotEqual(drifted.returncode, 0)
        self.assertIn("-replace=module.trace_location.terraform_data.binding", drifted.stderr)

        repair = self.tf("plan", "-replace=module.trace_location.terraform_data.binding", "-out=repair.tfplan", "-input=false", check=False)
        self.assertEqual(repair.returncode, 0, repair.stdout + repair.stderr)
        self.tf("apply", "-input=false", "repair.tfplan")
        self.assertEqual(self.tf("plan", "-detailed-exitcode", "-input=false", check=False).returncode, 0)

        ws = FakeWorkspace.load(self.state)
        self.assertEqual(len(ws.state["locations"]), 1, "repair reused the existing location")
        ws.bind_foreign("other_catalog.telemetry.agent")
        ws.save(self.state)
        foreign = self.tf("plan", "-input=false", check=False)
        self.assertNotEqual(foreign.returncode, 0)
        self.assertIn("different trace location", foreign.stderr)


if __name__ == "__main__":
    unittest.main()
