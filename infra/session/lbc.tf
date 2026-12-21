# AWS Load Balancer Controller. It creates no load balancer here (the ALB is Terraform's, alb.tf): its only job is
# the two TargetGroupBindings in the app chart, which keep the ALB's target groups pointed at the ui and keycloak
# pod IPs as pods come and go. Its IAM policy is AWS's published one for v3.8.0 (files/lbc-iam-policy.json).

resource "aws_iam_role" "lbc" {
  name               = "${var.name}-lb-controller"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy" "lbc" {
  name   = "aws-load-balancer-controller"
  role   = aws_iam_role.lbc.id
  policy = file("${path.module}/files/lbc-iam-policy.json")
}

resource "aws_eks_pod_identity_association" "lbc" {
  cluster_name    = module.eks.cluster_name
  namespace       = "kube-system"
  service_account = "aws-load-balancer-controller"
  role_arn        = aws_iam_role.lbc.arn
}

resource "helm_release" "lbc" {
  name       = "aws-load-balancer-controller"
  repository = "https://aws.github.io/eks-charts"
  chart      = "aws-load-balancer-controller"
  version    = "3.8.0"
  namespace  = "kube-system"
  timeout    = 600

  values = [yamlencode({
    clusterName  = module.eks.cluster_name
    region       = var.region
    vpcId        = module.vpc.vpc_id
    replicaCount = 1
    serviceAccount = {
      create = true
      name   = "aws-load-balancer-controller"
    }
    # Only TargetGroupBindings are used: no IngressClass, and no webhook that rewrites every Service.
    createIngressClassResource  = false
    enableServiceMutatorWebhook = false
  })]

  depends_on = [
    aws_eks_addon.coredns,
    aws_eks_pod_identity_association.lbc,
    aws_iam_role_policy.lbc,
  ]
}
