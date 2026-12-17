variable "name" { type = string }
variable "team" { type = string }
variable "server" {
  type    = string
  default = null
}
variable "vpc_id" { type = string }
variable "subnet_ids" { type = list(string) }
variable "security_group_ids" {
  type    = list(string)
  default = []
}
variable "public_egress" {
  type    = bool
  default = false
}
variable "compute" {
  type = object({
    min_tasks     = optional(number, 1)
    max_tasks     = optional(number, 2)
    drain_seconds = optional(number, 3600)
  })
  default  = {}
  nullable = false
  validation {
    condition = (
      floor(var.compute.min_tasks) == var.compute.min_tasks && floor(var.compute.max_tasks) == var.compute.max_tasks &&
      var.compute.min_tasks >= 0 && var.compute.max_tasks >= 1 && var.compute.max_tasks >= var.compute.min_tasks &&
      floor(var.compute.drain_seconds) == var.compute.drain_seconds && var.compute.drain_seconds >= 60 && var.compute.drain_seconds <= 3600
    )
    error_message = "Use whole task counts with 0 <= min_tasks <= max_tasks, max_tasks >= 1 and a drain time of 60 to 3600 seconds."
  }
}
variable "artifacts" {
  type = object({
    bucket             = string
    pairing_digest     = string
    launcher_digest    = optional(string)
    control_role       = optional(string)
    repository         = optional(string)
    repository_account = optional(string)
    image_digest       = string
  })
  default = null
}
locals {
  pins = var.artifacts == null ? {} : {
    Artifacts         = var.artifacts.bucket
    PairingDigest     = var.artifacts.pairing_digest
    LauncherDigest    = var.artifacts.launcher_digest
    ControlRole       = var.artifacts.control_role
    Repository        = var.artifacts.repository
    RepositoryAccount = var.artifacts.repository_account
    ImageDigest       = var.artifacts.image_digest
  }
}
resource "aws_cloudformation_stack" "integration" {
  name          = "tnl-${var.name}"
  capabilities  = ["CAPABILITY_IAM"]
  template_body = file("${path.module}/stack.yaml")
  parameters = { for key, value in merge(local.pins, {
    Team           = var.team
    Integration    = var.name
    ControlUrl     = var.server
    Vpc            = var.vpc_id
    Subnets        = join(",", var.subnet_ids)
    SecurityGroups = join(",", var.security_group_ids)
    PublicEgress   = var.public_egress ? "ServiceManaged" : "None"
    MinTasks       = tostring(var.compute.min_tasks)
    MaxTasks       = tostring(var.compute.max_tasks)
    DrainSeconds   = tostring(var.compute.drain_seconds)
  }) : key => value if value != null }
}
output "setup_url" { value = aws_cloudformation_stack.integration.outputs.SetupUrl }
output "security_group_id" { value = aws_cloudformation_stack.integration.outputs.PublisherSecurityGroup }
