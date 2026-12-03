# uc_traces: Unity Catalog ABAC for agent telemetry

A Terraform reference that stores agent telemetry (OpenTelemetry spans, logs and metrics, for example from Claude
Code) in Zerobus OTLP v2 Delta tables and governs those tables **in place** with Unity Catalog ABAC: one row filter
and eight type-correct column masks, scoped to a schema and driven by governed tags. Nothing is copied into a
"safe" view; a reader queries the real tables and sees what the four axes below allow.

```text
OTel Collector ──► Zerobus Ingest, or scripts/load_otel_adls.py from cloud storage   (ingest principal, policy-exempt)
                        │ rows                                  │ one ledger row per trace
                        ▼                                       ▼
<catalog>.telemetry.<prefix>_otel_{spans,logs}      <catalog>.governance.trace_access      owner, compartment,
<catalog>.telemetry.<prefix>_otel_metrics           <catalog>.governance.identity_mapping  sensitivity, release_state
        ▲                                                       ▲
        │ 9 schema-scoped policies: 1 row filter, 8 masks       │ read by governance.can_read_trace()
Reader (SQL warehouse) ── audience() = admin | coach | owner ───┘
```

## The four governance axes

A reader gets a span or log row only if the row filter passes, and gets each column through exactly one mask. Both
decisions depend on four independent axes and on nothing else.

| # | Axis | Values | Lives in | Non-admins read |
| --- | --- | --- | --- | --- |
| 1 | **Audience** | `owner`, `coach`, `admin`, `ingest` | account groups, `identity_mapping`, `governance.audience()` | see the matrix below |
| 2 | **Compartment** | `general`, or a restricted one (`executive`, `client`, `secrets`, `personal`, ...) | `trace_access.compartment` | `general` only |
| 3 | **Sensitivity** | per trace `ordinary` / `restricted`; per column a payload class | `trace_access.sensitivity`; coverage profile and `<ns>_sensitivity` tag | `ordinary` only, masked by class |
| 4 | **Release state** | `pending` → `published` → `withheld` | `trace_access.release_state` | `published` only |

Every axis fails closed: a missing ledger row, a NULL, a value outside the vocabulary, an owner alias without
exactly one enabled identity mapping, or two ledger rows for one trace all deny.

### 1. Audience

| Audience | Who | Rows | Payload |
| --- | --- | --- | --- |
| `admin` | members of `admin_group` | every trace, plus the grant-only tables (`metrics`, `annotations` where present) | unmasked |
| `coach` | members of `coach_group` | every owner's `general` + `ordinary` + `published` traces | prompt and tool payloads become `[MASKED FOR COACHING]`, log bodies too; home paths and e-mail addresses redacted; credentials scrubbed |
| `owner` | the account principal an `identity_mapping` row names | their own `general` + `ordinary` + `published` traces | inline credentials scrubbed |
| `ingest` | `ingest_principal` (loader or Zerobus) | exempt: every policy lists it under `EXCEPT` | raw, because it writes |

`governance.audience()` resolves admin, then coach, then owner; it is the only place group membership is read.

### 2. Compartment

A compartment is a need-to-know partition of whole traces. Rules map a restricted compartment to a regular
expression; the first rule (in compartment-name order) that matches any text of a trace labels it, and anything
else is `general`. The defaults are generic and live in `modules/uc_abac_policies/compartments.json`:

| Compartment | Matches |
| --- | --- |
| `personal` | an explicit private-scope marker such as `scope:private` |
| `secrets` | secret-bearing file references: `.env`, `.ssh/`, `.aws/credentials`, `id_rsa`, `id_ed25519`, `*.pem`, `*.pfx`, `*.p12`, `secrets`/`credentials` paths |

Set `compartment_rules` to replace them with your own (an `executive` or `client` compartment, say). The same map
renders `governance.classify_compartment()` and must reach every writer; the `loader_arguments` output carries it.

### 3. Sensitivity

Per trace, the ledger says `restricted` when a payload carries private-key material, else `ordinary`. Per column
and per attribute key, the coverage profile assigns one **payload class**, which says what the data is:

| Payload class | Meaning | Coach sees | Owner sees |
| --- | --- | --- | --- |
| `structural` | timing, counters, enums | as is | as is |
| `identifier` | opaque join keys | as is | as is |
| `metadata` | descriptive free text | scrubbed and redacted | scrubbed |
| `prompt_payload` | conversation content | `[MASKED FOR COACHING]` | scrubbed |
| `tool_payload` | tool inputs and results | `[MASKED FOR COACHING]` | scrubbed |
| `secret_bearing` | open containers and free-form output that may embed credentials | `[MASKED FOR COACHING]` | scrubbed |

An attribute VARIANT is `secret_bearing` as a whole: only the keys the profile classifies survive for a non-admin,
each treated by its own class; an unlisted key is withheld.

Unity Catalog allows one mask per column and requires the mask to return the column's exact type. So every column
also carries a physical **mask class** (`trace_id`, `text`, `attributes`, `log_body`, `events`, `links`, `status`,
`resource`, `scope`), assigned as the `<ns>_class` tag: one schema-scoped mask policy per class, with `trace_id`
the unmasked row-filter key. Anything above `identifier` must have a mask class; `policy_ddl.py describe` enforces it.

### 4. Release state

`pending`: the trace was seen but its owner or organization is not established yet. `published`: readable, subject
to the other axes. `withheld`: there is evidence it belongs to an organization outside the allowlist; terminal.

### The ledger: `governance.trace_access`

One row per trace, written only by the ingest principal. A span attribute can never grant access; this table does.

| Column | Meaning |
| --- | --- |
| `destination_prefix`, `otel_trace_id` | the key: table prefix and 32-hex trace ID |
| `source_namespace`, `source_author_key` | the owner alias, joined to `identity_mapping` (`unknown` until seen) |
| `session_key` | the session the trace belongs to |
| `compartment`, `sensitivity`, `release_state` | axes 2, 3 and 4 |

Writers upsert through `trace_contract.merge_access_sql`, which is monotonic: a restricted compartment never
returns to `general`, `restricted` and `withheld` are absorbing, and an unknown value is never merged into an open
one. Replayed or reordered batches therefore cannot widen access.

## Repository layout

| Path | Purpose |
| --- | --- |
| `databricks.tf`, `abac_policies.tf`, `variables.tf`, `outputs.tf`, `versions.tf` | The reference deployment: catalog, two schemas, the two lookups, both modules and the grants. |
| `modules/uc_otel_tables/` | The three plain managed Zerobus OTLP v2 tables (`otel.schemaVersion = v2`, `delta.checkpointPolicy = classic`). |
| `modules/uc_abac_policies/` | Governed tags, functions and policies: two coverage profiles, five SQL templates, `policy_ddl.py`. |
| `modules/uc_trace_location/` | Optional: bind an MLflow experiment to a table-prefix trace location instead of creating the tables. |
| `scripts/trace_contract.py` | The contract every writer shares: axis vocabularies, ledger merge rules, IDs, classifiers, scrubbers. |
| `scripts/load_otel_adls.py` | Temporary bridge: OTLP/JSON blobs in cloud storage → the tables and the ledger. |
| `scripts/test_offline.sh`, `scripts/audit_public.py`, `tests/` | The offline suite and the public-release audit. |

## How the policies are installed (`modules/uc_abac_policies`)

```hcl
module "abac" {
  source = "./modules/uc_abac_policies"

  workspace_host         = local.host
  sql_warehouse_id       = var.sql_warehouse_id
  catalog_name           = "otel_traces"
  telemetry_schema_name  = "telemetry"
  governance_schema_name = "governance"
  destination_prefix     = module.otel_tables.prefix
  tables                 = module.otel_tables.expected_tables # or module.trace_location.expected_tables
  verified_tables        = module.otel_tables.otel_tables     # or module.trace_location.otel_tables
  identity_mapping_table = "otel_traces.governance.identity_mapping"
  trace_access_table     = "otel_traces.governance.trace_access"
  source_namespace       = "claude_code"
  identity_mappings      = { alice = "alice@example.com" }
  admin_group            = "trace_admin"
  coach_group            = "trace_coach"
  ingest_principal       = "00000000-0000-0000-0000-000000000000"
  coverage_profile       = "claude_code" # or "mlflow"; coverage_file for your own
}
```

Three steps, each a gate for the next, all through the Statement Execution API:

1. **`describe`** (plan): the coverage profile must be consistent with itself and list every top-level column of
   `spans` and `logs` with its exact type. An unknown, missing or retyped column fails the plan.
2. **`apply`**: tags are assigned, then every function and policy is created with `CREATE OR REPLACE`, so an update
   swaps definitions in place and never leaves a table unprotected. Acceptance checks then run on the warehouse.
3. **`verify`** (plan and apply): routine bodies, policy types, principals and conditions, column tags and identity
   rows are read back and compared with the rendered DDL; a foreign policy in scope is drift too.

Reader grants depend on the readback, so nobody can select before the policies are proven in place. The lookups
live in the governance schema, outside the policy scope, because Unity Catalog rejects nested policies.

A coverage profile says which attribute keys exist: `mlflow` for MLflow span attributes (`mlflow.spanInputs`,
...), `claude_code` for native Claude Code OpenTelemetry (`prompt`, `tool_parameters`, `tool_result`, `error`, ...).

## The loader (`scripts/load_otel_adls.py`)

Use it while a collector can only write gzipped OTLP/JSON to cloud storage; drop it once Zerobus Ingest writes the
tables directly. It runs as the ingest principal, drains new files with Auto Loader and, per batch, merges the
ledger first and then appends spans, logs and metrics, so a restriction always lands before the rows it restricts.
A log event without a trace ID joins a trace derived deterministically from its `session.id`. It is written for
Serverless as well as classic compute: explicit schemas only, no SparkContext, the session taken from the batch.

```bash
python3 scripts/load_otel_adls.py \
  --source-path "abfss://<container>@<account>.dfs.core.windows.net/otlp" \
  --checkpoint-path "<checkpoint location>" \
  --destination-prefix otel_traces.telemetry.agent \
  --trace-access-table otel_traces.governance.trace_access \
  --allowed-org-id org-example
```

`terraform output -json loader_arguments` returns the deployment-specific part (prefix, ledger, namespace and
compartment rules) as a list, ready to use as the parameters of a job task. Ship `trace_contract.py` next to it.

## Quickstart

```bash
cp terraform.tfvars.example terraform.tfvars   # warehouse, owners, groups, ingest principal
terraform init -lockfile=readonly
terraform plan -out deployment.tfplan          # review, then:
terraform apply deployment.tfplan
terraform plan -detailed-exitcode              # a healthy deployment returns 0
```

You need Terraform `>= 1.11`, Python 3.10+ (3.11+ for the test suite) and the Databricks CLI authenticated as the deploying principal (the
helpers refuse to run against another workspace than the provider's), a Unity Catalog metastore with ABAC and
governed tags, and a SQL warehouse every reader has `CAN USE` on.

## Offline checks

```bash
./scripts/test_offline.sh --bootstrap   # once, with network: provider mirror into .offline/ (gitignored)
./scripts/test_offline.sh               # terraform fmt + test, every Python suite, the audit; isolated from your profile
python3 scripts/audit_public.py         # public-file audit on its own: 0 findings required
```

What that proves: the Terraform wiring (mock providers), the rendered DDL (against Terraform's own
`templatefile`), the row filter over all four axes, the two scalar masks and the ledger merge rules (executed by
SQLite), regex parity between SQL and Python, the loader's rows and SQL, and apply, readback and drift handling
against in-process fakes. What it cannot prove is Unity Catalog and Spark themselves: the VARIANT and struct masks
and the loader's Spark calls are checked by structure only, and **no live run backs this revision**. Treat the
first `terraform apply` as the acceptance test; it runs the warehouse checks and blocks reader grants until the
readback passes.

## Teardown

Revoke reader access first (`terraform plan -destroy -target=databricks_grant.reader_select -out=revoke.tfplan`,
review, apply), then `terraform destroy`. Policies and functions are not dropped by Terraform: drop them with SQL
(`DROP POLICY ... ON SCHEMA`, `DROP FUNCTION`) once you have decided what happens to retained telemetry, or set
`force_destroy = true` for a disposable deployment.

Licensed under the [MIT License](LICENSE), Copyright (c) 2026 Cauchy.
