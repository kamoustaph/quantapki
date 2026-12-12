locals {
  name_prefix = "${var.project}-${var.environment}"
  tags = merge(var.tags, {
    project     = "quantapki"
    environment = var.environment
    managed_by  = "terraform"
  })
}

module "resource_group" {
  source = "./modules/resource-group"

  name     = "rg-${local.name_prefix}"
  location = var.location
  tags     = local.tags
}

module "network" {
  source = "./modules/network"

  name_prefix         = local.name_prefix
  location            = var.location
  resource_group_name = module.resource_group.name
  address_space       = var.address_space
  subnet_prefix       = var.subnet_prefix
  ssh_source_ip       = var.ssh_source_ip
  tags                = local.tags
}

module "vm" {
  source = "./modules/vm"

  name_prefix         = local.name_prefix
  location            = var.location
  resource_group_name = module.resource_group.name
  subnet_id           = module.network.subnet_id
  vm_size             = var.vm_size
  ssh_public_key      = var.ssh_public_key
  tags                = local.tags
}