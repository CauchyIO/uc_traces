# Terraform and provider requirements, and the one workspace provider configuration the whole root uses.

terraform {
  # terraform_data, check blocks and mock providers in terraform test all fit inside this floor.
  required_version = ">= 1.11"

  required_providers {
    databricks = {
      source = "databricks/databricks"
      # Built and tested on 1.140.0 (see .terraform.lock.hcl), which ships databricks_tag_policy and
      # databricks_entity_tag_assignment.
      version = "~> 1.140"
    }
    # Used by modules/uc_abac_policies (and by the optional modules/uc_trace_location).
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}

# Unified authentication, configured once. policy_ddl.py uses the same profile (or the same environment) and
# refuses to run when the CLI resolves a different workspace host than this provider.
provider "databricks" {
  profile = var.databricks_profile
}
