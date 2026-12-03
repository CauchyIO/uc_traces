# Plans the actual root with mock providers and overridden external reads, so no helper script, CLI or workspace is
# touched. Plan runs only: terraform test would execute the local-exec provisioner on apply even for an overridden
# resource. What policy_ddl.py does with the bundle is covered by tests/test_abac_policies.py.

variables {
  sql_warehouse_id = "0123456789abcdef"
  ingest_principal = "00000000-0000-0000-0000-000000000000"
  owner_principals = {
    alice = "alice@example.com"
    bob   = "bob@example.com"
    carol = "carol@example.com"
  }
}

mock_provider "databricks" {
  mock_data "databricks_current_config" {
    defaults = { host = "https://example.cloud.databricks.com" }
  }
  mock_data "databricks_sql_warehouse" {
    defaults = { id = "0123456789abcdef" }
  }
}

mock_provider "external" {}

override_resource {
  target = module.abac.terraform_data.policy_sql
  values = { id = "policy-1" }
}

override_data {
  target = module.abac.data.external.columns
  values = { result = { coverage_revision = "columns-1", tables = "[\"logs\",\"metrics\",\"spans\"]", columns = "63" } }
}

override_data {
  target = module.abac.data.external.verify
  values = { result = { revision = "verify-1", functions = "14", policies = "9", column_tags = "65" } }
}

run "plan_wires_tables_ledger_policies_and_the_grant_split" {
  command = plan

  assert {
    condition     = output.otel_tables == { spans = "otel_traces.telemetry.agent_otel_spans", logs = "otel_traces.telemetry.agent_otel_logs", metrics = "otel_traces.telemetry.agent_otel_metrics" } && output.destination_prefix == "otel_traces.telemetry.agent"
    error_message = "The root governs the three Zerobus OTLP v2 tables of modules/uc_otel_tables, and nothing else."
  }
  assert {
    condition     = [for c in databricks_sql_table.trace_access.column : c.name] == ["destination_prefix", "otel_trace_id", "source_namespace", "source_author_key", "session_key", "compartment", "sensitivity", "release_state"] && alltrue([for c in databricks_sql_table.trace_access.column : c.type == "string" && c.nullable == false])
    error_message = "The ledger carries the trace key, its owner and one NOT NULL column per trace-level axis."
  }
  assert {
    condition     = length(databricks_grant.reader_select) == 10 && alltrue([for g in databricks_grant.reader_select : g.privileges == toset(["SELECT"]) && (endswith(g.table, "_otel_spans") || endswith(g.table, "_otel_logs"))])
    error_message = "Five readers x two policy-covered tables, read-only; no reader SELECT on metrics."
  }
  assert {
    condition     = keys(databricks_grant.admin_select_grant_only) == ["metrics"] && databricks_grant.admin_select_grant_only["metrics"].principal == "trace_admin"
    error_message = "Only the admin group may read the grant-only table."
  }
  assert {
    condition     = length(databricks_grant.ingest_tables) == 3 && alltrue([for g in databricks_grant.ingest_tables : g.privileges == toset(["SELECT", "MODIFY"]) && g.principal == var.ingest_principal])
    error_message = "The ingest principal needs explicit SELECT and MODIFY on all three tables."
  }
  assert {
    condition     = databricks_grant.ingest_trace_access.principal == var.ingest_principal && databricks_grant.ingest_governance_schema.principal == var.ingest_principal
    error_message = "Only the ingest principal is granted anything in the governance schema."
  }
  assert {
    condition     = length(output.policy_names) == 9 && output.policy_names[0] == "uc_traces_trace_visibility" && toset(keys(module.abac.protected_tables)) == toset(["spans", "logs"])
    error_message = "One row filter and eight mask policies on the telemetry schema, covering spans and logs."
  }
  assert {
    condition     = module.abac.tag_keys == { scope = "uc_traces_scope", class = "uc_traces_class", sensitivity = "uc_traces_sensitivity" } && length(module.abac.function_names) == 14
    error_message = "Three governed tag keys and fourteen policy functions."
  }
  assert {
    condition     = output.audiences.owner == var.owner_principals && output.audiences.coach == "trace_coach" && output.audiences.admin == "trace_admin" && output.audiences.ingest == var.ingest_principal
    error_message = "The four audiences are exactly the declared principals."
  }
  assert {
    condition     = slice(output.loader_arguments, 0, 7) == ["--destination-prefix", "otel_traces.telemetry.agent", "--trace-access-table", "otel_traces.governance.trace_access", "--source-namespace", "claude_code", "--compartment-rules"] && keys(jsondecode(output.loader_arguments[7])) == ["personal", "secrets"]
    error_message = "The loader is pointed at this deployment with the same compartment rules the policies render."
  }
}

run "rendered_ddl_matches_the_python_mirror" {
  command = plan

  # tests/test_abac_policies.py mirrors main.tf's template_vars; these assertions pin the HCL side of each one.
  assert {
    condition     = [for s in jsondecode(module.abac.statement_bundle).sections : s.name] == ["identity_mapping", "row_filter", "masks", "policies"]
    error_message = "Bundle sections must run in dependency order."
  }
  assert {
    condition     = jsondecode(module.abac.statement_bundle).params == { source_namespace = "claude_code", alias_0 = "alice", alias_1 = "bob", alias_2 = "carol", principal_0 = "alice@example.com", principal_1 = "bob@example.com", principal_2 = "carol@example.com" }
    error_message = "Identity mappings travel as indexed named parameters in alias order."
  }
  assert {
    condition     = !strcontains(jsondecode(module.abac.statement_bundle).sections[0].sql, "@example.com") && strcontains(jsondecode(module.abac.statement_bundle).sections[0].sql, "(:source_namespace, :alias_2, :principal_2)")
    error_message = "No principal may be spliced into the identity-mapping SQL."
  }
  assert {
    condition     = strcontains(jsondecode(module.abac.statement_bundle).sections[1].sql, "WHEN is_account_group_member('trace_admin') THEN 'admin'\n  WHEN is_account_group_member('trace_coach') THEN 'coach'") && strcontains(jsondecode(module.abac.statement_bundle).sections[1].sql, "a.destination_prefix = 'otel_traces.telemetry.agent'") && strcontains(jsondecode(module.abac.statement_bundle).sections[1].sql, "FROM otel_traces.governance.trace_access AS a\n    LEFT JOIN otel_traces.governance.identity_mapping AS m")
    error_message = "Audience groups, destination prefix and lookups must render as in the Python mirror."
  }
  assert {
    condition     = strcontains(jsondecode(module.abac.statement_bundle).sections[2].sql, "array('error', 'prompt', 'tool_parameters', 'tool_result')") && strcontains(jsondecode(module.abac.statement_bundle).sections[2].sql, "array('attempt', 'cache_creation_tokens', ") && strcontains(jsondecode(module.abac.statement_bundle).sections[2].sql, "' THEN 'personal'\n  WHEN v RLIKE r'") && strcontains(jsondecode(module.abac.statement_bundle).sections[2].sql, "mask_status(v struct<message:string,code:string>)")
    error_message = "Payload keys, allowlist, compartment rules and mask types must render from the claude_code profile and the default rules."
  }
  assert {
    condition     = length(regexall("CREATE OR REPLACE POLICY uc_traces_", jsondecode(module.abac.statement_bundle).sections[3].sql)) == 9 && strcontains(jsondecode(module.abac.statement_bundle).sections[3].sql, "EXCEPT `00000000-0000-0000-0000-000000000000`") && strcontains(jsondecode(module.abac.statement_bundle).sections[3].sql, "TO `account users`") && strcontains(jsondecode(module.abac.statement_bundle).sections[3].sql, "MATCH COLUMNS has_tag_value('uc_traces_class', 'log_body') AS c") && strcontains(jsondecode(module.abac.statement_bundle).sections[3].sql, "WHEN has_tag_value('uc_traces_scope', 'trace_keyed')")
    error_message = "Nine policies on the telemetry schema, to account users except the ingest principal, matched by tag."
  }
  assert {
    condition     = length(jsondecode(module.abac.statement_bundle).column_tags.uc_traces_class) == 22 && length(jsondecode(module.abac.statement_bundle).column_tags.uc_traces_sensitivity) == 43 && jsondecode(module.abac.statement_bundle).column_tags.uc_traces_class["agent_otel_spans.trace_id"] == "trace_id" && jsondecode(module.abac.statement_bundle).column_tags.uc_traces_sensitivity["agent_otel_logs.body"] == "prompt_payload"
    error_message = "Every reader column carries one sensitivity tag; every non-structural one also carries one class tag."
  }
}

run "deployment_choices_reach_the_policies" {
  command = plan

  variables {
    coverage_profile  = "mlflow"
    compartment_rules = { executive = "(?i)board[\\s_-]*pack" }
  }

  assert {
    condition     = strcontains(jsondecode(module.abac.statement_bundle).sections[2].sql, "RETURN CASE\n  WHEN v RLIKE r'(?i)board[\\s_-]*pack' THEN 'executive'\n  ELSE 'general'\nEND") && strcontains(jsondecode(module.abac.statement_bundle).sections[2].sql, "array('mlflow.spanInputs', 'mlflow.spanOutputs')")
    error_message = "Custom compartment rules replace the defaults, and the profile selects the payload keys."
  }
  assert {
    condition     = jsondecode(output.loader_arguments[7]) == { executive = "(?i)board[\\s_-]*pack" }
    error_message = "The loader receives the same rules."
  }
}

# --- Root input validation ----------------------------------------------------------------------------------

run "governance_inside_policy_scope" {
  command = plan
  variables { governance_schema_name = "telemetry" }
  expect_failures = [var.governance_schema_name]
}

run "ingest_is_an_owner" {
  command = plan
  variables { ingest_principal = "Bob@example.com" }
  expect_failures = [var.ingest_principal]
}

run "ingest_is_the_admin_group" {
  command = plan
  variables { ingest_principal = "trace_admin" }
  expect_failures = [var.ingest_principal]
}

run "coach_equals_admin" {
  command = plan
  variables { coach_group = "trace_admin" }
  expect_failures = [var.admin_group]
}

run "two_aliases_for_one_principal" {
  command = plan
  variables { owner_principals = { alice = "alice@example.com", bob = "Alice@example.com" } }
  expect_failures = [var.owner_principals]
}

run "malformed_names_and_ids" {
  command = plan
  variables {
    catalog_name         = "Bad-Name"
    table_prefix         = "agent.otel"
    sql_warehouse_id     = "not-a-warehouse"
    catalog_storage_root = "https://example.invalid/root"
    databricks_profile   = " "
    owner_principals     = { Alice = "alice`@example.com" }
  }
  expect_failures = [var.catalog_name, var.table_prefix, var.sql_warehouse_id, var.catalog_storage_root, var.databricks_profile, var.owner_principals]
}
