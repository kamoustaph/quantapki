output "resource_group_name" {
  value = module.resource_group.name
}

output "resource_group_id" {
  value = module.resource_group.id
}

output "subnet_id" {
  value = module.network.subnet_id
}

output "vm_public_ip" {
  value = module.vm.public_ip
}

