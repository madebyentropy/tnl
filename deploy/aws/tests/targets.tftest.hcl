mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-west-2" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_resource "aws_cloudformation_stack" {
    defaults = { outputs = { PublisherSecurityGroup = "sg-abcdef00", SetupUrl = "https://control.example.test/setup/test" } }
  }
}

variables {
  name       = "production"
  team       = "shop"
  vpc_id     = "vpc-01234567"
  subnet_ids = ["subnet-01234567"]
}

run "target_rules" {
  variables {
    allowed_targets = {
      orders    = { rds_instance = "orders-prod", security_group = "sg-00112233", port = 5433 }
      users     = { rds_cluster = "users-prod", create_security_group = true, port = 3306 }
      cluster   = { eks = "shop" }
      cache     = { security_group = "sg-11223344", port = 6379 }
      duplicate = { rds_instance = "orders-prod" }
    }
  }
  assert {
    condition = (
      aws_cloudformation_stack.integration.parameters.RdsInstances == "arn:aws:rds:us-west-2:123456789012:db:orders-prod" &&
      aws_cloudformation_stack.integration.parameters.RdsClusters == "arn:aws:rds:us-west-2:123456789012:cluster:users-prod" &&
      aws_cloudformation_stack.integration.parameters.EksClusters == "arn:aws:eks:us-west-2:123456789012:cluster/shop"
    )
    error_message = "Discovery must use exact, distinct ARNs."
  }
  assert {
    condition = (
      length(aws_security_group.target) == 1 &&
      output.target_security_group_ids.users == aws_security_group.target["users"].id &&
      length(aws_vpc_security_group_ingress_rule.target) == 3 &&
      length(aws_vpc_security_group_egress_rule.publisher) == 3 &&
      aws_vpc_security_group_ingress_rule.target["orders"].security_group_id == "sg-00112233" &&
      aws_vpc_security_group_ingress_rule.target["orders"].referenced_security_group_id == "sg-abcdef00" &&
      aws_vpc_security_group_egress_rule.publisher["orders"].security_group_id == "sg-abcdef00" &&
      aws_vpc_security_group_egress_rule.publisher["orders"].referenced_security_group_id == "sg-00112233" &&
      aws_vpc_security_group_ingress_rule.target["orders"].from_port == 5433 &&
      aws_vpc_security_group_egress_rule.publisher["orders"].to_port == 5433
    )
    error_message = "Only managed targets should get paired TCP rules on their own port."
  }
}

run "remove_last_target" {
  assert {
    condition = (
      aws_cloudformation_stack.integration.parameters.RdsInstances == "" &&
      aws_cloudformation_stack.integration.parameters.RdsClusters == "" &&
      aws_cloudformation_stack.integration.parameters.EksClusters == "" &&
      length(output.target_security_group_ids) == 0
    )
    error_message = "Removing the last target must clear the stack parameters and network rules."
  }
}

run "reject_ambiguous_grant" {
  command = plan
  variables {
    allowed_targets = { orders = { rds_instance = "orders", rds_cluster = "all" } }
  }
  expect_failures = [var.allowed_targets]
}

run "reject_wildcard" {
  command = plan
  variables {
    allowed_targets = { everything = { eks = "*" } }
  }
  expect_failures = [var.allowed_targets]
}
