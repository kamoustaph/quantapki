module "resource_group" {
  source = "./modules/resource-group"

  name     = "rg-${var.project}-app"
  location = var.location
  tags     = var.tags
}