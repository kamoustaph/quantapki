module "resource_group" {
  source = "./modules/resource-group"

  name     = "rg-${var.project}-app"
  location = var.location
  tags     = var.tags
}

module "network" {
  source = "./modules/network"

  name_prefix         = var.project
  location            = var.location
  resource_group_name = module.resource_group.name
  ssh_source_ip       = var.ssh_source_ip
  tags                = var.tags
}

module "vm" {
  source = "./modules/vm"

  name_prefix         = var.project
  location            = var.location
  resource_group_name = module.resource_group.name
  subnet_id           = module.network.subnet_id
  ssh_public_key      = var.ssh_public_key
  tags                = var.tags
}