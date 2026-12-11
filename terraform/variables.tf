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