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
variable "allowed_targets" {
  description = "Named RDS or EKS lookups and optional TCP rules. Omit the group and port to manage networking separately."
  # preserve field presence: a group ID or port can still be unknown at plan time.
  type     = any
  default  = {}
  nullable = false
  validation {
    condition = try(alltrue([for key, t in var.allowed_targets : (
      can(regex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", key)) &&
      length(setsubtract(keys(t), ["rds_instance", "rds_cluster", "eks", "security_group", "create_security_group", "port"])) == 0 &&
      length(setintersection(keys(t), ["rds_instance", "rds_cluster", "eks"])) <= 1 &&
      length(setintersection(keys(t), ["security_group", "create_security_group"])) == (contains(keys(t), "port") ? 1 : 0) &&
      length(keys(t)) > 0 &&
      (!contains(keys(t), "create_security_group") || try(t.create_security_group == true, false)) &&
      (!contains(keys(t), "security_group") || can(regex("^sg-[a-f0-9]+$", t.security_group))) &&
      (!contains(keys(t), "port") || try(t.port == floor(t.port) && t.port >= 1 && t.port <= 65535, false)) &&
      (!contains(keys(t), "rds_instance") || can(regex("^[a-z][a-z0-9-]{0,62}$", t.rds_instance))) &&
      (!contains(keys(t), "rds_cluster") || can(regex("^[a-z][a-z0-9-]{0,62}$", t.rds_cluster))) &&
      (!contains(keys(t), "eks") || can(regex("^[A-Za-z][A-Za-z0-9_-]{0,99}$", t.eks)))
    )]), false)
    error_message = "Use one exact rds_instance, rds_cluster or eks name, a port with security_group or create_security_group = true, or both a lookup and a network rule."
  }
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
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}
locals {
  scope = "${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}"
  rules = { for key, t in var.allowed_targets : key => t if contains(keys(t), "port") }
  target_groups = {
    for key, t in local.rules : key => contains(keys(t), "security_group") ? t.security_group : aws_security_group.target[key].id
  }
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
    RdsInstances   = join(",", distinct([for t in var.allowed_targets : "arn:aws:rds:${local.scope}:db:${t.rds_instance}" if contains(keys(t), "rds_instance")]))
    RdsClusters    = join(",", distinct([for t in var.allowed_targets : "arn:aws:rds:${local.scope}:cluster:${t.rds_cluster}" if contains(keys(t), "rds_cluster")]))
    EksClusters    = join(",", distinct([for t in var.allowed_targets : "arn:aws:eks:${local.scope}:cluster/${t.eks}" if contains(keys(t), "eks")]))
    PublicEgress   = var.public_egress ? "ServiceManaged" : "None"
    MinTasks       = tostring(var.compute.min_tasks)
    MaxTasks       = tostring(var.compute.max_tasks)
    DrainSeconds   = tostring(var.compute.drain_seconds)
  }) : key => value if value != null }
}
resource "aws_security_group" "target" {
  for_each    = { for key, t in local.rules : key => t if contains(keys(t), "create_security_group") }
  name_prefix = "tnl-${var.name}-${each.key}-"
  vpc_id      = var.vpc_id
}
resource "aws_vpc_security_group_ingress_rule" "target" {
  for_each                     = local.rules
  security_group_id            = local.target_groups[each.key]
  referenced_security_group_id = aws_cloudformation_stack.integration.outputs.PublisherSecurityGroup
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}
resource "aws_vpc_security_group_egress_rule" "publisher" {
  for_each                     = local.rules
  security_group_id            = aws_cloudformation_stack.integration.outputs.PublisherSecurityGroup
  referenced_security_group_id = local.target_groups[each.key]
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}
output "setup_url" { value = aws_cloudformation_stack.integration.outputs.SetupUrl }
output "security_group_id" { value = aws_cloudformation_stack.integration.outputs.PublisherSecurityGroup }
output "target_security_group_ids" { value = local.target_groups }
