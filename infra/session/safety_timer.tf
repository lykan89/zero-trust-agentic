# Safety timer: if a session is still up session_minutes (4.5 h) after it started, EventBridge Scheduler deletes
# the parts that cost the most per hour, without you or Terraform:
#   at +4h30: the node group, the load balancer, the NAT gateway and the Bedrock endpoint
#   at +4h50: the EKS control plane (it can only go once its node group is gone)
# What is left (VPC, subnets, one Elastic IP at $0.005/h, the 10 GB database volume, log groups, WAF) costs
# almost nothing; down.sh removes it.
# The start time is recorded once (time_static), so re-applying during a session does not move the timer.
# To get more time: infra/scripts/extend.sh (restarts the 4.5 h from now).

resource "time_static" "session_start" {}

locals {
  stop_at    = timeadd(time_static.session_start.rfc3339, "${var.session_minutes}m")
  stop_at_cp = timeadd(time_static.session_start.rfc3339, "${var.session_minutes + 20}m")

  # Scheduler wants at(yyyy-mm-ddThh:mm:ss) with no zone suffix.
  at_nodes = "at(${formatdate("YYYY-MM-DD'T'hh:mm:ss", local.stop_at)})"
  at_cp    = "at(${formatdate("YYYY-MM-DD'T'hh:mm:ss", local.stop_at_cp)})"

  teardown_first = merge(
    {
      nodegroup = {
        arn   = "arn:aws:scheduler:::aws-sdk:eks:deleteNodegroup"
        input = { ClusterName = module.eks.cluster_name, NodegroupName = element(split(":", module.node_group.node_group_id), 1) }
      }
      loadbalancer = {
        arn   = "arn:aws:scheduler:::aws-sdk:elasticloadbalancingv2:deleteLoadBalancer"
        input = { LoadBalancerArn = aws_lb.this.arn }
      }
      natgateway = {
        arn   = "arn:aws:scheduler:::aws-sdk:ec2:deleteNatGateway"
        input = { NatGatewayId = module.vpc.natgw_ids[0] }
      }
    },
    var.enable_bedrock_endpoint ? {
      bedrockendpoint = {
        arn   = "arn:aws:scheduler:::aws-sdk:ec2:deleteVpcEndpoints"
        input = { VpcEndpointIds = [aws_vpc_endpoint.bedrock_runtime[0].id] }
      }
    } : {}
  )
}

data "aws_iam_policy_document" "scheduler_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.persistent.account_id]
    }
  }
}

resource "aws_iam_role" "safety_timer" {
  name               = "${var.name}-safety-timer"
  assume_role_policy = data.aws_iam_policy_document.scheduler_trust.json
}

data "aws_iam_policy_document" "safety_timer" {
  statement {
    actions   = ["eks:DeleteNodegroup", "eks:DescribeNodegroup"]
    resources = [module.node_group.node_group_arn]
  }
  statement {
    actions   = ["eks:DeleteCluster", "eks:DescribeCluster"]
    resources = [module.eks.cluster_arn]
  }
  statement {
    actions   = ["elasticloadbalancing:DeleteLoadBalancer"]
    resources = [aws_lb.this.arn]
  }
  statement {
    actions   = ["ec2:DeleteNatGateway", "ec2:DeleteVpcEndpoints"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = ["zero-trust-agentic"]
    }
  }
}

resource "aws_iam_role_policy" "safety_timer" {
  name   = "teardown"
  role   = aws_iam_role.safety_timer.id
  policy = data.aws_iam_policy_document.safety_timer.json
}

resource "aws_scheduler_schedule" "teardown" {
  for_each = local.teardown_first

  name                         = "${var.name}-safety-${each.key}"
  schedule_expression          = local.at_nodes
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = each.value.arn
    role_arn = aws_iam_role.safety_timer.arn
    input    = jsonencode(each.value.input)

    retry_policy {
      maximum_retry_attempts = 3
    }
  }
}

resource "aws_scheduler_schedule" "teardown_control_plane" {
  name                         = "${var.name}-safety-controlplane"
  schedule_expression          = local.at_cp
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:eks:deleteCluster"
    role_arn = aws_iam_role.safety_timer.arn
    input    = jsonencode({ Name = module.eks.cluster_name })

    retry_policy {
      maximum_retry_attempts = 10
    }
  }
}
