output "cluster_name" {
  value = module.eks.cluster_name
}

output "kubeconfig_command" {
  description = "Run this once per session so kubectl talks to the new cluster."
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name}"
}

output "app_url" {
  description = "The site. The certificate is self-signed, so the browser warns once: continue to the site."
  value       = "${local.public_url}/"
}

output "approval_page_url" {
  description = "Where approvers sign emails with their passkey. Their browser must trust the certificate below first."
  value       = "${local.approve_url}/"
}

output "certificate_pem" {
  description = "The load balancer's certificate, to trust on an approver's computer (infra/README.md)."
  value       = tls_self_signed_cert.alb.cert_pem
}

output "demo_logins" {
  description = "This session's demo users and their random passwords: terraform output -json demo_logins"
  value       = { for u, p in random_password.demo_user : u => p.result }
  sensitive   = true
}

output "keycloak_admin" {
  description = "Keycloak admin (user zta-admin). The console is blocked on the load balancer: kubectl port-forward."
  value       = random_password.app["keycloak-admin"].result
  sensitive   = true
}

output "safety_timer_fires_at_utc" {
  value = local.stop_at
}

output "vpc_id" {
  value = module.vpc.vpc_id
}

output "app_image_digest" {
  description = "The app image this session runs (extend.sh and down.sh reuse it)."
  value       = var.app_image_digest
}
