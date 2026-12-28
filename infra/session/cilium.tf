# --- 3. Cilium in ENI mode --------------------------------------------------------------------------------------
# Every pod gets a real VPC address from extra network interfaces (ENIs) that the Cilium operator attaches to the
# node. kube-proxy is replaced by Cilium's eBPF service handling. Hubble records every flow (used in Phase 4).

data "aws_iam_policy_document" "cilium_operator" {
  # Describe calls cannot be limited to a resource.
  statement {
    sid = "Describe"
    actions = [
      "ec2:DescribeInstanceTypes",
      "ec2:DescribeInstances",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeRouteTables",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSubnets",
      "ec2:DescribeTags",
      "ec2:DescribeVpcs",
    ]
    resources = ["*"]
  }

  # A new ENI: its subnet and its security groups must be in this session's VPC. The ENI itself does not exist yet, so
  # AWS sends no ec2:Vpc for it, and a rule that asks for one refuses every new ENI (B-60).
  statement {
    sid     = "CreateEnisInThisVpc"
    actions = ["ec2:CreateNetworkInterface"]
    resources = [
      "arn:aws:ec2:${var.region}:${local.persistent.account_id}:subnet/*",
      "arn:aws:ec2:${var.region}:${local.persistent.account_id}:security-group/*",
    ]
    condition {
      test     = "ArnEquals"
      variable = "ec2:Vpc"
      values   = [module.vpc.vpc_arn]
    }
  }

  statement {
    sid       = "CreateEnisThemselves"
    actions   = ["ec2:CreateNetworkInterface"]
    resources = ["arn:aws:ec2:${var.region}:${local.persistent.account_id}:network-interface/*"]
  }

  # Changes to existing ENIs only inside this session's VPC.
  statement {
    sid = "ManageEnisInThisVpc"
    actions = [
      "ec2:AssignPrivateIpAddresses",
      "ec2:AttachNetworkInterface",
      "ec2:DeleteNetworkInterface",
      "ec2:ModifyNetworkInterfaceAttribute",
      "ec2:UnassignPrivateIpAddresses",
    ]
    resources = ["*"]
    condition {
      test     = "ArnEquals"
      variable = "ec2:Vpc"
      values   = [module.vpc.vpc_arn]
    }
  }

  # Attaching an ENI, and marking it for deletion with its instance, also touch the instance: only this cluster's node.
  statement {
    sid       = "AttachToClusterNodes"
    actions   = ["ec2:AttachNetworkInterface", "ec2:ModifyNetworkInterfaceAttribute"]
    resources = ["arn:aws:ec2:${var.region}:${local.persistent.account_id}:instance/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/eks:cluster-name"
      values   = [var.name]
    }
  }

  statement {
    sid       = "TagNewEnis"
    actions   = ["ec2:CreateTags"]
    resources = ["arn:aws:ec2:${var.region}:${local.persistent.account_id}:network-interface/*"]
  }
}

resource "aws_iam_role" "cilium_operator" {
  name               = "${var.name}-cilium-operator"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy" "cilium_operator" {
  name   = "eni-ipam"
  role   = aws_iam_role.cilium_operator.id
  policy = data.aws_iam_policy_document.cilium_operator.json
}

# The association must exist before the operator pod starts, so EKS injects the credentials into it.
resource "aws_eks_pod_identity_association" "cilium_operator" {
  cluster_name    = module.eks.cluster_name
  namespace       = "kube-system"
  service_account = "cilium-operator"
  role_arn        = aws_iam_role.cilium_operator.arn
}

resource "helm_release" "cilium" {
  name       = "cilium"
  repository = "https://helm.cilium.io"
  chart      = "cilium"
  version    = var.cilium_version
  namespace  = "kube-system"

  # No node exists yet, so nothing can become ready: do not wait. The node group waits for Cilium instead.
  wait = false

  values = [yamlencode({
    cluster = { name = var.name }

    eni = {
      enabled             = true
      awsReleaseExcessIPs = true
    }
    ipam        = { mode = "eni" }
    routingMode = "native"

    # Pods on different machines talk through WireGuard (ADR 0043). There is one node, but two while AWS replaces it. The
    # nodes reach each other's port (UDP 51871) by EKS' own security group.
    encryption = { enabled = true, type = "wireguard" }

    # kube-proxy replacement needs to know where the API server is, because there is no kube-proxy to find it.
    kubeProxyReplacement = true
    k8sServiceHost       = replace(module.eks.cluster_endpoint, "https://", "")
    k8sServicePort       = 443

    operator = {
      replicas = 1
      serviceAccount = {
        name = "cilium-operator"
      }
    }

    hubble = {
      relay = { enabled = true }
      ui    = { enabled = false }
    }
  })]

  depends_on = [
    aws_eks_addon.pod_identity_agent,
    aws_eks_pod_identity_association.cilium_operator,
    aws_iam_role_policy.cilium_operator,
  ]
}
