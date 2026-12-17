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
    type          = string
    idle_seconds  = optional(number)
    min_tasks     = optional(number)
    max_tasks     = optional(number)
    drain_seconds = optional(number)
  })
  validation {
    condition = (
      var.compute.type == "microvm" ?
      var.compute.min_tasks == null && var.compute.max_tasks == null && var.compute.drain_seconds == null :
      var.compute.type == "ecs" && var.compute.idle_seconds == null &&
      coalesce(var.compute.min_tasks, 1) >= 1 && coalesce(var.compute.max_tasks, 2) >= coalesce(var.compute.min_tasks, 1)
    )
    error_message = "Set idle_seconds for microvm or task counts and drain_seconds for ecs."
  }
}
variable "artifacts" {
  type = object({
    bucket             = string
    pairing_digest     = string
    launcher_digest    = optional(string)
    guest_digest       = optional(string)
    control_role       = optional(string)
    repository         = optional(string)
    repository_account = optional(string)
    image_digest       = optional(string)
  })
  default = null
}
locals {
  pins = var.artifacts == null ? {} : {
    Artifacts         = var.artifacts.bucket
    PairingDigest     = var.artifacts.pairing_digest
    LauncherDigest    = var.artifacts.launcher_digest
    GuestDigest       = var.artifacts.guest_digest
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
    Compute        = var.compute.type
    IdleSeconds    = tostring(var.compute.idle_seconds)
    MinTasks       = tostring(var.compute.min_tasks)
    MaxTasks       = tostring(var.compute.max_tasks)
    DrainSeconds   = tostring(var.compute.drain_seconds)
  }) : key => value if value != null }
}
output "setup_url" { value = aws_cloudformation_stack.integration.outputs.SetupUrl }
output "security_group_id" { value = aws_cloudformation_stack.integration.outputs.PublisherSecurityGroup }
