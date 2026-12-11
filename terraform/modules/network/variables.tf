variable "name_prefix" {
  description = "Prefixe des noms (ex: qpki)"
  type        = string
}

variable "location" {
  type = string
}

variable "resource_group_name" {
  type = string
}

variable "address_space" {
  type    = list(string)
  default = ["10.10.0.0/16"]
}

variable "subnet_prefix" {
  type    = string
  default = "10.10.1.0/24"
}

variable "ssh_source_ip" {
  description = "Ton IP publique autorisee en SSH (format x.x.x.x/32)"
  type        = string
}

variable "tags" {
  type    = map(string)
  default = {}
}