# The workspace Databricks provider (governed tags and their assignments) and hashicorp/external (the
# policy_ddl.py reads). The provider configuration is inherited from the root module.

terraform {
  required_version = ">= 1.11"

  required_providers {
    databricks = {
      source  = "databricks/databricks"
      version = "~> 1.140"
    }
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}
