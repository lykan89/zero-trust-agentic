# The app itself: namespace, per-session secrets, AWS identities for the pods that call AWS, and the Helm
# release of deploy/chart (all pods: ui, api, token service, approval page, gateway, 4 MCP servers, with web research also
# the researcher and a fifth MCP server, Postgres, Redis, OPA, Vault, Keycloak, Portkey, Mailpit; with Logfire also the
# trace collector).
#
# Secrets: every password, token and key below is random and made fresh for each session. They sit in this
# stack's state (encrypted S3 bucket, gone at `down.sh`) and in Kubernetes Secrets (KMS-encrypted). The model
# provider key, the Firecrawl key and the Logfire token are NOT among them: the API, the researcher, the web tool server
# and the trace collector each read the one they need from SSM Parameter Store with their own AWS identity.

resource "kubernetes_namespace_v1" "zta" {
  metadata {
    name = "zta"
    labels = {
      # Pod Security Admission: the "restricted" profile (non-root, no privilege escalation, seccomp, no caps).
      "pod-security.kubernetes.io/enforce" = "restricted"
      "pod-security.kubernetes.io/audit"   = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
    }
  }

  depends_on = [aws_eks_addon.coredns]
}

# --- Random per-session secrets ---------------------------------------------------------------------------------
resource "random_password" "app" {
  for_each = toset([
    "postgres", "vault-db", "keycloak-db", "keycloak-admin", "keycloak-client", "approval-client", "log-key",
  ])

  length  = 32
  special = false # these go into URLs, shell variables and SQL; 32 alphanumerics is ~190 bits
}

# A key and a self-signed certificate for each pod that serves TLS (ADR 0043). The load balancer accepts any certificate;
# the email server trusts exactly the mail server's.
resource "tls_private_key" "pod" {
  for_each    = toset(["approval-page", "keycloak", "mailpit", "ui"])
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "pod" {
  for_each              = tls_private_key.pod
  private_key_pem       = each.value.private_key_pem
  dns_names             = [each.key]
  validity_period_hours = 24 * 7
  allowed_uses          = ["digital_signature", "server_auth"]

  subject {
    common_name = each.key
  }
}

# The app's own Ed25519 key (run tickets, tool tokens and A2A tokens). Only the token service gets the private key; the
# API, the researcher, the gateway and the MCP servers get public_key_pem alone and cannot sign a token.
resource "tls_private_key" "jwt" {
  algorithm = "ED25519"
}

# --- Keycloak realm: the repository's realm file, made safe for the internet --------------------------------------
# keycloak/realm-zta.json is a local demo with well-known passwords (public repository). Here every demo user gets
# a random password and needs an authenticator app, both clients get a random secret, and the only redirect of each is
# its own https address.
resource "random_password" "demo_user" {
  for_each = toset([for u in local.realm_src.users : u.username])

  length  = 20
  special = true
  # People copy these from `terraform output -json`, which prints & < > as \u0026 and so on (B-63).
  override_special = "!#%*+-_=?@"
  min_special      = 2
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
}

locals {
  public_host = aws_lb.this.dns_name
  public_url  = "https://${local.public_host}"
  approve_url = "https://${local.public_host}:${aws_lb_listener.approval_page.port}"
  realm_src   = jsondecode(file("${path.module}/../../keycloak/realm-zta.json"))

  # Only these two of the realm file's clients exist on AWS.
  realm_clients = {
    zta-web     = { url = local.public_url, secret = random_password.app["keycloak-client"].result }
    zta-approve = { url = local.approve_url, secret = random_password.app["approval-client"].result }
  }

  realm = merge(local.realm_src, {
    sslRequired    = "external"
    browserFlow    = "password and one-time code" # everyone, at every sign-in (ADR 0044)
    passwordPolicy = "length(15) and notUsername and notEmail"
    users = [for u in local.realm_src.users : merge(u, {
      credentials = [{ type = "password", value = random_password.demo_user[u.username].result, temporary = false }]
    })]
    clients = [for c in local.realm_src.clients : merge(c, {
      secret       = local.realm_clients[c.clientId].secret
      rootUrl      = local.realm_clients[c.clientId].url
      redirectUris = ["${local.realm_clients[c.clientId].url}/"] # one exact address, no wildcard
      webOrigins   = [local.realm_clients[c.clientId].url]
      attributes   = merge(c.attributes, { "post.logout.redirect.uris" = "${local.realm_clients[c.clientId].url}/" })
    }) if contains(keys(local.realm_clients), c.clientId)]
  })
}

# --- AWS identities (EKS Pod Identity) for the pods that call AWS ------------------------------------------------
# The model: its key, and the Bedrock model behind it. For the two pods that call one, the API and the researcher.
data "aws_iam_policy_document" "model" {
  statement {
    sid       = "ReadModelKey"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${local.persistent.account_id}:parameter${var.model_api_key_parameter}"]
  }

  dynamic "statement" {
    for_each = var.fallback_model_id == "" ? [] : [1]
    content {
      sid       = "FallbackModel"
      actions   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      resources = ["arn:aws:bedrock:${var.region}::foundation-model/${var.fallback_model_id}"]
    }
  }
}

data "aws_iam_policy_document" "api" {
  source_policy_documents = [data.aws_iam_policy_document.model.json]

  dynamic "statement" {
    for_each = var.enable_bedrock_guardrail ? [1] : []
    content {
      sid       = "IngestGuardrail"
      actions   = ["bedrock:ApplyGuardrail"]
      resources = ["arn:aws:bedrock:${var.region}:${local.persistent.account_id}:guardrail/${local.persistent.guardrail_id}"]
    }
  }
}

# The web researcher (ADR 0040), only with web research on: the model and nothing else of the API's.
data "aws_iam_policy_document" "researcher" {
  source_policy_documents = [data.aws_iam_policy_document.model.json]
}

data "aws_iam_policy_document" "code_runner" {
  statement {
    sid       = "RunSandbox"
    actions   = ["lambda:InvokeFunction"]
    resources = local.persistent.sandbox_function_arns
  }
}

# Web research (ADR 0026), only when switched on: the web tool server reads the Firecrawl key, and nothing else.
data "aws_iam_policy_document" "web" {
  statement {
    sid       = "ReadFirecrawlKey"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${local.persistent.account_id}:parameter${var.firecrawl_api_key_parameter}"]
  }
}

# Traces to Logfire (ADR 0049), only when switched on: the collector reads the project's write token, and nothing else.
data "aws_iam_policy_document" "trace_collector" {
  statement {
    sid       = "ReadLogfireToken"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${local.persistent.account_id}:parameter${var.logfire_token_parameter}"]
  }
}

# Vault opens itself with this key after a restart (ADR 0045).
data "aws_iam_policy_document" "vault" {
  statement {
    sid       = "Unseal"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"]
    resources = [local.persistent.vault_unseal_key_arn]
  }
}

locals {
  pod_roles = merge({
    api             = { service_account = "zta-api", policy = data.aws_iam_policy_document.api.json }
    mcp-code-runner = { service_account = "zta-mcp-code-runner", policy = data.aws_iam_policy_document.code_runner.json }
    vault           = { service_account = "zta-vault", policy = data.aws_iam_policy_document.vault.json }
    }, var.enable_web_research ? {
    mcp-web    = { service_account = "zta-mcp-web", policy = data.aws_iam_policy_document.web.json }
    researcher = { service_account = "zta-researcher", policy = data.aws_iam_policy_document.researcher.json }
    } : {}, var.enable_logfire ? {
    trace-collector = { service_account = "zta-trace-collector", policy = data.aws_iam_policy_document.trace_collector.json }
  } : {})
}

resource "aws_iam_role" "pod" {
  for_each           = local.pod_roles
  name               = "${var.name}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy" "pod" {
  for_each = local.pod_roles
  name     = "app"
  role     = aws_iam_role.pod[each.key].id
  policy   = each.value.policy
}

resource "aws_eks_pod_identity_association" "pod" {
  for_each        = local.pod_roles
  cluster_name    = module.eks.cluster_name
  namespace       = kubernetes_namespace_v1.zta.metadata[0].name
  service_account = each.value.service_account
  role_arn        = aws_iam_role.pod[each.key].arn
}

# --- Which release key the pods believe (ADR 0046) ---------------------------------------------------------------
# The public key next to the manifest is only as good as the image it lies in. So the pods are told which key it has to
# be, by the one that has the private half: AWS KMS.
locals {
  kms_release_key  = try(local.persistent.release_public_key, "")
  release_key      = var.release_key_in_kms ? local.kms_release_key : ""
  release_key_file = replace(file("${path.module}/../../manifests/release-signing.pub"), "/-----[A-Z ]+-----|\\s/", "")
}

# --- The app chart ----------------------------------------------------------------------------------------------
resource "helm_release" "app" {
  name      = "zta"
  chart     = "${path.module}/../../deploy/chart"
  namespace = kubernetes_namespace_v1.zta.metadata[0].name
  timeout   = 1200 # first start: image pull, seeding, Keycloak build

  # If a start fails, Helm keeps the name and Terraform forgets the release, so the next up.sh would stop at "cannot
  # re-use a name that is still in use" (B-62). These two let it take over what the failed start left behind:
  # take_ownership also compares custom objects (the Cilium rules) with what is live, which Helm skips without it.
  replace        = true
  take_ownership = true

  values = [yamlencode({
    publicHost = local.public_host
    region     = var.region
    releaseKey = local.release_key
    image = {
      repository = local.ecr_repository_url
      digest     = var.app_image_digest
    }
    model = {
      provider = "openai"
      baseUrl  = var.model_base_url
      name     = var.model_name
      # For the cost limit of a run (policy/data.json).
      priceInputPerMtok  = var.model_price_input_per_mtok
      priceOutputPerMtok = var.model_price_output_per_mtok
      apiKeyParameter    = var.model_api_key_parameter
      fallbackModel      = var.fallback_model_id
      clearedFor         = var.model_cleared_for
    }
    webResearch = {
      enabled         = var.enable_web_research
      apiKeyParameter = var.firecrawl_api_key_parameter
    }
    logfire = {
      enabled        = var.enable_logfire
      region         = var.logfire_region
      tokenParameter = var.logfire_token_parameter
    }
    guardrail = {
      id      = var.enable_bedrock_guardrail ? local.persistent.guardrail_id : ""
      version = var.enable_bedrock_guardrail ? local.persistent.guardrail_version : ""
    }
    sandbox = {
      lambdaFunction = local.persistent.sandbox_function_name
      isolation      = local.persistent.sandbox_isolation
    }
    vault = {
      unsealKey = local.persistent.vault_unseal_key_arn
    }
    targetGroups = {
      ui           = aws_lb_target_group.ui.arn
      keycloak     = aws_lb_target_group.keycloak.arn
      approvalPage = aws_lb_target_group.approval_page.arn
    }
    albSourceCidrs = module.vpc.public_subnets_cidr_blocks
    files = {
      postgresFirstStart = file("${path.module}/../../postgres/first-start.sh")
      postgresRoles      = file("${path.module}/../../postgres/roles.sql")

      seed      = { for f in fileset("${path.module}/../../seed", "*.sql") : f => file("${path.module}/../../seed/${f}") }
      policy    = { for f in fileset("${path.module}/../../policy", "*.{rego,json}") : f => file("${path.module}/../../policy/${f}") if !endswith(f, "_test.rego") }
      vaultInit = file("${path.module}/../../vault/init.sh")
    }
  })]

  # The chart's `secrets`. Not in `values`: when the release changes, the plan prints the old release's values in clear
  # text, and only what is set here is left out (B-66). type = "literal": the value is read as YAML, and JSON is YAML.
  set_sensitive = [{
    name = "secrets"
    type = "literal"
    value = jsonencode({
      postgresPassword      = random_password.app["postgres"].result
      vaultDbPassword       = random_password.app["vault-db"].result
      keycloakDbPassword    = random_password.app["keycloak-db"].result
      keycloakAdminPassword = random_password.app["keycloak-admin"].result
      keycloakClientSecret  = random_password.app["keycloak-client"].result
      approvalClientSecret  = random_password.app["approval-client"].result
      logKey                = random_password.app["log-key"].result
      jwtPrivateKeyPem      = tls_private_key.jwt.private_key_pem
      jwtPublicKeyPem       = tls_private_key.jwt.public_key_pem
      certificates = { for name, made in tls_self_signed_cert.pod : name => {
        cert = made.cert_pem
        key  = tls_private_key.pod[name].private_key_pem_pkcs8
      } }
      realmJson = jsonencode(local.realm)
    })
  }]

  lifecycle {
    precondition {
      condition     = !var.release_key_in_kms || local.kms_release_key != ""
      error_message = "infra/persistent does not say yet which key AWS KMS signs with. Run infra/scripts/persistent.sh first."
    }
    precondition {
      condition     = !var.release_key_in_kms || local.kms_release_key == local.release_key_file
      error_message = "manifests/release-signing.pub is not the key in AWS KMS, so every pod would refuse this release. Sign it there first (infra/README.md, \"The release key\"), or start this session with -var=release_key_in_kms=false."
    }
  }

  depends_on = [
    helm_release.policies, # admission rules first, so no pod is ever admitted without them
    helm_release.lbc,      # the TargetGroupBindings need the controller's webhook
    aws_eks_addon.ebs_csi, # Postgres' and Vault's volumes
    aws_eks_pod_identity_association.pod,
    aws_iam_role_policy.pod,
  ]
}
