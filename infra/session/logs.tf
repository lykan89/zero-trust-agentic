# The log collector (deploy/log-shipper): sends the audit trail and the security events of the pods to Microsoft
# Sentinel, which e-mails you when one of the rules in infra/detection fires (ADR 0031). Off until that stack exists.
# A namespace of its own: the collector reads a folder of the node, which the restricted profile of zta forbids.

data "terraform_remote_state" "detection" {
  count   = var.enable_sentinel ? 1 : 0
  backend = "s3"
  config = {
    bucket = var.state_bucket
    key    = "detection.tfstate"
    region = var.region
  }
}

resource "kubernetes_namespace_v1" "logs" {
  count = var.enable_sentinel ? 1 : 0
  metadata {
    name   = "logs"
    labels = { "pod-security.kubernetes.io/warn" = "baseline" }
  }

  depends_on = [aws_eks_addon.coredns]
}

data "aws_iam_policy_document" "log_shipper" {
  statement {
    sid       = "ReadSentinelSecret"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${local.persistent.account_id}:parameter${var.sentinel_secret_parameter}"]
  }
}

resource "aws_iam_role" "log_shipper" {
  count              = var.enable_sentinel ? 1 : 0
  name               = "${var.name}-log-shipper"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy" "log_shipper" {
  count  = var.enable_sentinel ? 1 : 0
  name   = "secret"
  role   = aws_iam_role.log_shipper[0].id
  policy = data.aws_iam_policy_document.log_shipper.json
}

resource "aws_eks_pod_identity_association" "log_shipper" {
  count           = var.enable_sentinel ? 1 : 0
  cluster_name    = module.eks.cluster_name
  namespace       = kubernetes_namespace_v1.logs[0].metadata[0].name
  service_account = "log-shipper"
  role_arn        = aws_iam_role.log_shipper[0].arn
}

resource "helm_release" "log_shipper" {
  count     = var.enable_sentinel ? 1 : 0
  name      = "log-shipper"
  chart     = "${path.module}/../../deploy/log-shipper"
  namespace = kubernetes_namespace_v1.logs[0].metadata[0].name

  values = [yamlencode({
    keyImage        = "${local.ecr_repository_url}@${var.app_image_digest}"
    region          = var.region
    session         = kubernetes_namespace_v1.zta.metadata[0].uid
    secretParameter = var.sentinel_secret_parameter
    azure = {
      tenantId = data.terraform_remote_state.detection[0].outputs.tenant_id
      clientId = data.terraform_remote_state.detection[0].outputs.collector_client_id
      endpoint = data.terraform_remote_state.detection[0].outputs.ingestion_endpoint
      ruleId   = data.terraform_remote_state.detection[0].outputs.collection_rule_id
    }
  })]

  depends_on = [helm_release.cilium, aws_iam_role_policy.log_shipper, aws_eks_pod_identity_association.log_shipper]
}
