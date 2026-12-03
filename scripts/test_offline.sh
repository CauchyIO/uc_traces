#!/usr/bin/env bash
# Offline suite: the Terraform tests, every Python test and the release audit, isolated from live tfvars, state,
# profiles and cloud credentials.
#
#   ./scripts/test_offline.sh --bootstrap   once, with network: mirror the locked providers into .offline/
#   ./scripts/test_offline.sh               any time after, with networking disabled
#
# The run copies an allowlist of source files into a trapped temporary directory, points HOME, the Terraform CLI
# config and the Databricks config at that directory, and clears TF_VAR_*, TF_CLI_ARGS*, TF_DATA_DIR and ambient
# cloud authentication, so it can never discover the operator's terraform.tfvars, state or ~/.databrickscfg.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIRROR="$ROOT/.offline/terraform-providers"
umask 077

if [[ "${1:-}" == "--bootstrap" ]]; then
  mkdir -p "$MIRROR"
  (cd "$ROOT" && terraform providers mirror -platform="$(terraform version -json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["platform"])')" "$MIRROR")
  echo "Provider mirror ready in .offline/terraform-providers (gitignored)."
  exit 0
fi
[[ -d "$MIRROR" ]] || { echo "No provider mirror; run ./scripts/test_offline.sh --bootstrap once (needs network)." >&2; exit 1; }

TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/uc-traces-tests.XXXXXX")"
trap 'rm -rf "$TEST_DIR"' EXIT

# Allowlist: the root Terraform sources, the lock file, the modules, the tests and the scripts.
cp "$ROOT"/*.tf "$ROOT/.terraform.lock.hcl" "$TEST_DIR/"
cp -R "$ROOT/modules" "$ROOT/tests" "$ROOT/scripts" "$TEST_DIR/"
find "$TEST_DIR" -name __pycache__ -type d -prune -exec rm -rf {} +
mkdir -p "$TEST_DIR/home"
cat > "$TEST_DIR/terraformrc" <<RC
provider_installation {
  filesystem_mirror {
    path    = "$MIRROR"
    include = ["registry.terraform.io/*/*"]
  }
  direct {
    exclude = ["registry.terraform.io/*/*"]
  }
}
RC

(
  # -E: BSD sed (macOS) has no \| in basic regular expressions.
  while IFS= read -r key; do unset "$key"; done < <(env | sed -nE 's/^((TF_VAR_|TF_CLI_ARGS|DATABRICKS_|ARM_|AZURE_|AWS_|GOOGLE_)[^=]*|TF_DATA_DIR|TF_PLUGIN_CACHE_DIR)=.*/\1/p')
  export HOME="$TEST_DIR/home" TF_CLI_CONFIG_FILE="$TEST_DIR/terraformrc" DATABRICKS_CONFIG_FILE="$TEST_DIR/home/.databrickscfg-absent"
  export TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1 PYTHONDONTWRITEBYTECODE=1
  cd "$TEST_DIR"
  terraform fmt -check -recursive
  for module in . modules/uc_otel_tables; do
    (cd "$module" && terraform init -backend=false -input=false -no-color >/dev/null && terraform test -no-color)
  done
  export UC_TRACES_TF_PLUGIN_DIR="$TEST_DIR/.terraform/providers"
  python3 -m unittest discover -s tests -p 'test_*.py' -v
)
# The release audit needs the real git work tree (tracked plus untracked, nonignored files), so it runs there.
python3 "$ROOT/scripts/audit_public.py"
