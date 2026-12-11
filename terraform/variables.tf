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
    project    = "quantapki"
    managed_by = "terraform"
    env        = "dev"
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