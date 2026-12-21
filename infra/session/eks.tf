# EKS standard mode with Cilium as the only network plugin (no AWS VPC CNI, no kube-proxy).
# Order matters, and Terraform follows it through depends_on:
#   1. control plane (module.eks)            - no node groups, no add-ons
#   2. Pod Identity agent add-on             - so the Cilium operator can get AWS credentials
#   3. Cilium (helm, cilium.tf)              - installed before any node exists
#   4. the node group                        - nodes come up tainted until Cilium is ready on them
#   5. CoreDNS and the EBS CSI driver add-ons - need a working pod network

# Trivy flags two settings inside this module; both are accepted in .trivyignore.yaml (an ignore comment here does
# not reach resources inside a module): the public API endpoint (open only to admin_cidr, one /32) and the node
# security group's outbound rule (nodes pull images and call AWS; pod egress is limited by Cilium policies).
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "21.30.2"

  name               = var.name
  kubernetes_version = var.kubernetes_version

  vpc_id     = module.vpc.vpc_id
  subnet_ids = module.vpc.private_subnets

  # Kubernetes API: private inside the VPC, and public only to your own IP (admin_cidr).
  endpoint_private_access      = true
  endpoint_public_access       = true
  endpoint_public_access_cidrs = [var.admin_cidr]

  # Access entries (no aws-auth ConfigMap). Whoever runs `terraform apply` becomes cluster admin.
  authentication_mode                      = "API"
  enable_cluster_creator_admin_permissions = true

  # Kubernetes Secrets are envelope-encrypted with the persistent KMS key.
  create_kms_key = false
  encryption_config = {
    provider_key_arn = local.persistent.eks_secrets_key_arn
    resources        = ["secrets"]
  }

  # Control-plane audit logs for the Phase 6 detections; kept 7 days.
  enabled_log_types                      = ["audit", "authenticator"]
  cloudwatch_log_group_retention_in_days = 7

  deletion_protection = false
  addons              = null # managed below, in the order above
}

# --- 2. Pod Identity agent -------------------------------------------------------------------------------------
resource "aws_eks_addon" "pod_identity_agent" {
  cluster_name = module.eks.cluster_name
  addon_name   = "eks-pod-identity-agent"
}

data "aws_iam_policy_document" "pod_identity_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

# --- 4. One node ------------------------------------------------------------------------------------------------
module "node_group" {
  source  = "terraform-aws-modules/eks/aws//modules/eks-managed-node-group"
  version = "21.30.2"

  name               = "main"
  cluster_name       = module.eks.cluster_name
  kubernetes_version = module.eks.cluster_version

  # AL2023 nodes bootstrap with nodeadm, which needs these three values.
  cluster_endpoint     = module.eks.cluster_endpoint
  cluster_auth_base64  = module.eks.cluster_certificate_authority_data
  cluster_service_cidr = module.eks.cluster_service_cidr

  subnet_ids                        = module.vpc.private_subnets
  cluster_primary_security_group_id = module.eks.cluster_primary_security_group_id
  vpc_security_group_ids            = [module.eks.node_security_group_id]

  ami_type       = "AL2023_ARM_64_STANDARD"
  instance_types = [var.node_instance_type]
  capacity_type  = var.node_capacity_type

  min_size     = 1
  max_size     = 1
  desired_size = 1

  block_device_mappings = {
    root = {
      device_name = "/dev/xvda"
      ebs = {
        volume_size           = var.node_disk_gb
        volume_type           = "gp3"
        encrypted             = true
        delete_on_termination = true
      }
    }
  }

  # IMDSv2 only, and hop limit 1: pods cannot reach the node's instance metadata (and so not its IAM role).
  metadata_options = {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  # No VPC CNI on this cluster, so the node role does not need the CNI policy.
  iam_role_attach_cni_policy = false

  # Application pods wait until the Cilium agent on the node is ready and removes this taint.
  taints = {
    cilium = {
      key    = "node.cilium.io/agent-not-ready"
      value  = "true"
      effect = "NO_EXECUTE"
    }
  }

  depends_on = [helm_release.cilium]
}

# --- 5. Add-ons that need pod networking -----------------------------------------------------------------------
resource "aws_eks_addon" "coredns" {
  cluster_name = module.eks.cluster_name
  addon_name   = "coredns"
  configuration_values = jsonencode({
    replicaCount = 1 # one node, so one replica
  })

  depends_on = [module.node_group]
}

resource "aws_iam_role" "ebs_csi" {
  name               = "${var.name}-ebs-csi"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy_attachment" "ebs_csi" {
  role       = aws_iam_role.ebs_csi.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy"
}

resource "aws_eks_addon" "ebs_csi" {
  cluster_name = module.eks.cluster_name
  addon_name   = "aws-ebs-csi-driver"

  pod_identity_association {
    role_arn        = aws_iam_role.ebs_csi.arn
    service_account = "ebs-csi-controller-sa"
  }

  depends_on = [module.node_group, aws_iam_role_policy_attachment.ebs_csi]
}
