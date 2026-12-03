# No provider configuration here: the module uses the built-in terraform_data and hashicorp/external.
# Workspace access goes through the Databricks CLI with the optional profile or unified authentication.

terraform {
  required_version = ">= 1.11"

  required_providers {
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}
