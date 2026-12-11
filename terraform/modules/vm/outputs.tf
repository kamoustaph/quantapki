output "public_ip" {
  value = azurerm_public_ip.this.ip_address
}

output "vm_id" {
  value = azurerm_linux_virtual_machine.this.id
}

output "principal_id" {
  description = "Identite managee de la VM (servira pour Key Vault)"
  value       = azurerm_linux_virtual_machine.this.identity[0].principal_id
}