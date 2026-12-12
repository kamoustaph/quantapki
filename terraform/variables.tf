variable "project" {
  description = "Nom court du projet, utilisé dans les noms des ressources"
  type        = string
  default     = "qpki"
}

variable "location" {
  description = "Region Azure"
  type        = string
  default     = "belgiumcentral"
}

variable "tags" {
  description = "Tags communs a toutes les ressources"
  type        = map(string)
  default = {
    
  }
}

variable "ssh_source_ip" {
  description = "IP autorisee en SSH, ex: 1.2.3.4/32"
  type        = string
}

variable "ssh_public_key" {
  description = "Cle publique SSH de l'admin"
  type        = string
}


variable "environment" {
  description = "dev, staging ou prod"
  type        = string
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment doit valoir dev, staging ou prod."
  }
}

variable "address_space" {
  type = list(string)
}

variable "subnet_prefix" {
  type = string
}

variable "vm_size" {
  type = string
}