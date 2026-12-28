# The public entry point: one Application Load Balancer, HTTPS only, owned by Terraform (so `terraform destroy`
# removes it and nothing keeps billing). There is no domain, so the certificate is self-signed for the load
# balancer's own DNS name: the browser shows a warning once, and the traffic is still encrypted.
#
#   https://<alb dns name>/           -> ui pod (Streamlit, 8501)
#   https://<alb dns name>/auth/...   -> keycloak pod (8443): the sign-in pages; everything else there is a 403
#   https://<alb dns name>:8443/      -> approval page pod (8517; ADR 0038). A port of its own makes it an origin of its
#                                        own: no script of the chat page can read it, and a signature that such a
#                                        script asks for names the chat page, so the email server refuses it
#
# A browser offers no passkey on a page whose certificate it warns about, so approvers trust this one on their computer
# first (infra/README.md, "The approval page"). With a domain and a real certificate that step is gone.
#
# The AWS Load Balancer Controller (lbc.tf) only keeps the target groups pointed at the current pod IPs.
# WAF (managed rule sets, IP reputation, rate limits on sign-in) sits in front when enable_waf is true.

resource "aws_security_group" "alb" {
  name        = "${var.name}-alb"
  description = "Load balancer: HTTPS in from allowed_cidrs; out only to the ui, keycloak and approval page pods"
  vpc_id      = module.vpc.vpc_id
}

#trivy:ignore:AVD-AWS-0107 The site is public on purpose (allowed_cidrs); WAF and Keycloak protect it.
resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  for_each = toset(var.allowed_cidrs)

  security_group_id = aws_security_group.alb.id
  description       = "HTTPS from ${each.value}"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = each.value
}

#trivy:ignore:AVD-AWS-0107 As above; the approval page wants a sign-in and a passkey.
resource "aws_vpc_security_group_ingress_rule" "alb_approval_page" {
  for_each = toset(var.allowed_cidrs)

  security_group_id = aws_security_group.alb.id
  description       = "Approval page from ${each.value}"
  ip_protocol       = "tcp"
  from_port         = 8443
  to_port           = 8443
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "alb_to_pods" {
  for_each = { ui = 8501, keycloak = 8443, approval-page = 8517 }

  security_group_id = aws_security_group.alb.id
  description       = "To the ${each.key} pods"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
  cidr_ipv4         = var.vpc_cidr
}

# In Cilium ENI mode the pods' network interfaces carry the node's security group, so that group must let the
# load balancer in on these pod ports (and nothing else).
resource "aws_vpc_security_group_ingress_rule" "nodes_from_alb" {
  for_each = { ui = 8501, keycloak = 8443, approval-page = 8517 }

  security_group_id            = module.eks.node_security_group_id
  description                  = "Load balancer to the ${each.key} pods"
  ip_protocol                  = "tcp"
  from_port                    = each.value
  to_port                      = each.value
  referenced_security_group_id = aws_security_group.alb.id
}

#trivy:ignore:AVD-AWS-0053 Internet-facing on purpose: this is the site's front door.
resource "aws_lb" "this" {
  name                       = "${var.name}-alb"
  load_balancer_type         = "application"
  internal                   = false
  security_groups            = [aws_security_group.alb.id]
  subnets                    = module.vpc.public_subnets
  drop_invalid_header_fields = true
  enable_deletion_protection = false
  idle_timeout               = 300 # Streamlit keeps a websocket open

  # The default adds the client's address to what the client sent. A long made-up address then stops Keycloak from
  # counting wrong passwords (B-122). So Keycloak sees the load balancer's address; the client's is in the WAF log.
  xff_header_processing_mode = "remove"
}

# --- Self-signed certificate for the load balancer's DNS name, imported into ACM ---------------------------------
resource "tls_private_key" "alb" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "alb" {
  private_key_pem = tls_private_key.alb.private_key_pem

  subject {
    common_name  = aws_lb.this.dns_name
    organization = "zero-trust-agentic demo"
  }
  dns_names             = [aws_lb.this.dns_name]
  validity_period_hours = 24 * 7
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

resource "aws_acm_certificate" "alb" {
  private_key      = tls_private_key.alb.private_key_pem
  certificate_body = tls_self_signed_cert.alb.cert_pem

  lifecycle {
    create_before_destroy = true
  }
}

# --- Target groups (pod IPs) ------------------------------------------------------------------------------------
# HTTPS up to the pod (ADR 0043): a password typed on the sign-in page crosses the network once more here, and this node
# type doesn't encrypt its traffic by itself. The load balancer doesn't check the pods' certificates (AWS offers no such
# check): it stops who listens, not who can answer in a pod's place.
resource "aws_lb_target_group" "ui" {
  name                 = "${var.name}-ui"
  target_type          = "ip"
  protocol             = "HTTPS"
  port                 = 8501
  vpc_id               = module.vpc.vpc_id
  deregistration_delay = 10

  health_check {
    protocol = "HTTPS"
    path     = "/_stcore/health"
    matcher  = "200"
  }

  stickiness {
    type    = "lb_cookie"
    enabled = true
  }
}

resource "aws_lb_target_group" "keycloak" {
  name                 = "${var.name}-keycloak"
  target_type          = "ip"
  protocol             = "HTTPS"
  port                 = 8443
  vpc_id               = module.vpc.vpc_id
  deregistration_delay = 10

  health_check {
    protocol = "HTTPS"
    path     = "/auth/realms/zta/.well-known/openid-configuration"
    matcher  = "200"
  }
}

resource "aws_lb_target_group" "approval_page" {
  name                 = "${var.name}-approval-page"
  target_type          = "ip"
  protocol             = "HTTPS"
  port                 = 8517
  vpc_id               = module.vpc.vpc_id
  deregistration_delay = 10

  health_check {
    protocol = "HTTPS"
    path     = "/health"
    matcher  = "200"
  }
}

# --- HTTPS listeners and routing --------------------------------------------------------------------------------
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.alb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.ui.arn
  }
}

resource "aws_lb_listener" "approval_page" {
  load_balancer_arn = aws_lb.this.arn
  port              = 8443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.alb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.approval_page.arn
  }
}

# Of Keycloak, the internet reaches what a browser needs to sign somebody in: the start, the forms, and the files those
# pages load. A list of what is open, so that a new address of Keycloak starts closed (B-196). The API and the approval
# page exchange codes and refresh tokens inside the cluster, so a stolen one can't be used from outside.
resource "aws_lb_listener_rule" "keycloak" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 10

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.keycloak.arn
  }

  condition {
    path_pattern {
      values = [
        "/auth/realms/zta/protocol/openid-connect/auth",
        "/auth/realms/zta/login-actions/*",
        "/auth/resources/*",
      ]
    }
  }
}

# The rest is refused: the admin console and the master realm (use kubectl port-forward), and the token endpoint.
resource "aws_lb_listener_rule" "keycloak_closed" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 20

  action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      status_code  = "403"
      message_body = "Forbidden"
    }
  }

  condition {
    path_pattern {
      values = ["/auth", "/auth/*"]
    }
  }
}

# --- WAF --------------------------------------------------------------------------------------------------------
locals {
  waf_managed_rules = {
    AWSManagedRulesAmazonIpReputationList = 10
    AWSManagedRulesKnownBadInputsRuleSet  = 20
    AWSManagedRulesCommonRuleSet          = 30
  }
}

resource "aws_wafv2_web_acl" "this" {
  count = var.enable_waf ? 1 : 0

  name  = "${var.name}-alb"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  # Sign-in brute force: at most 100 sign-in form posts per client IP in 5 minutes (Keycloak also locks the
  # account after 5 failures). This is the "rate limit in front of Keycloak" from the checklist.
  rule {
    name     = "signin-rate-limit"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = 100
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"
        scope_down_statement {
          byte_match_statement {
            search_string         = "/auth/realms/zta/login-actions/"
            positional_constraint = "STARTS_WITH"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "signin-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  # Everything else: 2,000 requests per client IP in 5 minutes.
  rule {
    name     = "global-rate-limit"
    priority = 2
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = 2000
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "global-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  dynamic "rule" {
    for_each = local.waf_managed_rules
    content {
      name     = rule.key
      priority = rule.value
      override_action {
        none {}
      }
      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.key

          # The upload page posts documents larger than the Common rule set's 8 KB body limit: count, don't block.
          dynamic "rule_action_override" {
            for_each = rule.key == "AWSManagedRulesCommonRuleSet" ? ["SizeRestrictions_BODY"] : []
            content {
              name = rule_action_override.value
              action_to_use {
                count {}
              }
            }
          }
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.key
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.name}-alb"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "this" {
  count        = var.enable_waf ? 1 : 0
  resource_arn = aws_lb.this.arn
  web_acl_arn  = aws_wafv2_web_acl.this[0].arn
}

# WAF logs (blocked and allowed requests) for the detections phase; the name must start with aws-waf-logs-.
#trivy:ignore:AVD-AWS-0017 Default CloudWatch encryption is enough for 7 days of session logs.
resource "aws_cloudwatch_log_group" "waf" {
  count             = var.enable_waf ? 1 : 0
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = 7
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  count                   = var.enable_waf ? 1 : 0
  resource_arn            = aws_wafv2_web_acl.this[0].arn
  log_destination_configs = [aws_cloudwatch_log_group.waf[0].arn]

  # A WAF log line holds the request's headers and query string. These carry the sign-in cookie, tokens and, on the
  # way back from Keycloak, the one-time sign-in code. WAF still inspects them; it writes REDACTED.
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }
  redacted_fields {
    single_header {
      name = "referer"
    }
  }
  redacted_fields {
    query_string {}
  }
}
