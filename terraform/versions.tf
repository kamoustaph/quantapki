terraform {
  required_version = ">= 1.9"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0" # toute version 4.x, jamais la 5 sans le décider
    }
  }

  # Le state est dans Azure Storage ; les détails sont dans backend.hcl
  backend "azurerm" {}
}

provider "azurerm" {
  features {}
  # subscription_id est lu dans la variable d'environnement ARM_SUBSCRIPTION_ID
}