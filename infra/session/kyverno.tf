# Kyverno admission control: in the zta namespace, a pod is only admitted if its app image carries a valid
# keyless Cosign signature from this repository's release workflow on main (Sigstore: Fulcio certificate +
# Rekor transparency log). The other images have to be the ones in the app's chart, digest and all (a native
# ValidatingAdmissionPolicy that works even when Kyverno is switched off). The policies live in deploy/policies and are
# installed before the app.

locals {
  ecr_repository_url = local.persistent.ecr_repository_urls["zta/app"]
  ecr_repository_arn = "arn:aws:ecr:${var.region}:${local.persistent.account_id}:repository/zta/app"
}

resource "aws_iam_role" "kyverno" {
  count              = var.enable_kyverno ? 1 : 0
  name               = "${var.name}-kyverno"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

# Kyverno reads the signature bundles from ECR, so it needs pull rights on the one repository (and nothing else).
data "aws_iam_policy_document" "kyverno" {
  statement {
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    actions = [
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchCheckLayerAvailability",
      "ecr:DescribeImages",
      "ecr:ListImages",
    ]
    resources = [local.ecr_repository_arn]
  }
}

resource "aws_iam_role_policy" "kyverno" {
  count  = var.enable_kyverno ? 1 : 0
  name   = "ecr-read-zta-app"
  role   = aws_iam_role.kyverno[0].id
  policy = data.aws_iam_policy_document.kyverno.json
}

resource "aws_eks_pod_identity_association" "kyverno" {
  count           = var.enable_kyverno ? 1 : 0
  cluster_name    = module.eks.cluster_name
  namespace       = "kyverno"
  service_account = "kyverno-admission-controller"
  role_arn        = aws_iam_role.kyverno[0].arn
}

resource "helm_release" "kyverno" {
  count            = var.enable_kyverno ? 1 : 0
  name             = "kyverno"
  repository       = "https://kyverno.github.io/kyverno"
  chart            = "kyverno"
  version          = "3.10.0"
  namespace        = "kyverno"
  create_namespace = true
  timeout          = 900

  values = [yamlencode({
    admissionController = {
      replicas = 1
      rbac     = { serviceAccount = { name = "kyverno-admission-controller" } }
    }
    backgroundController = { replicas = 1 }
    cleanupController    = { replicas = 1 }
    reportsController    = { replicas = 1 }
  })]

  depends_on = [
    aws_eks_addon.coredns,
    aws_eks_pod_identity_association.kyverno,
    aws_iam_role_policy.kyverno,
  ]
}

resource "helm_release" "policies" {
  name      = "zta-policies"
  chart     = "${path.module}/../../deploy/policies"
  namespace = "kube-system"

  values = [yamlencode({
    namespace        = kubernetes_namespace_v1.zta.metadata[0].name
    verifySignatures = var.enable_kyverno
    imageGlob        = "${local.ecr_repository_url}*"
    appImage         = local.ecr_repository_url
    thirdPartyImages = values(yamldecode(file("${path.module}/../../deploy/chart/values.yaml")).images)
    signer = {
      issuer  = "https://token.actions.githubusercontent.com"
      subject = "https://github.com/${var.github_repository}/.github/workflows/release.yml@refs/heads/main"
    }
  })]

  depends_on = [helm_release.kyverno]
}
