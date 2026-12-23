# Falco: runtime detection on the node with the modern eBPF probe (no kernel module). Alerts go to the pod's log
# as JSON (kubectl logs -n falco ds/falco), which the log collector sends to Sentinel (logs.tf). The rules are the ones
# built into the pinned Falco image; falcoctl does not download anything at run time.

resource "helm_release" "falco" {
  count            = var.enable_falco ? 1 : 0
  name             = "falco"
  repository       = "https://falcosecurity.github.io/charts"
  chart            = "falco"
  version          = "9.2.2"
  namespace        = "falco"
  create_namespace = true
  timeout          = 600

  values = [yamlencode({
    driver = { kind = "modern_ebpf" }
    tty    = true
    falco = {
      json_output                  = true
      json_include_output_property = true
    }
    falcoctl = {
      artifact = {
        install = { enabled = false }
        follow  = { enabled = false }
      }
    }
    resources = {
      requests = { cpu = "100m", memory = "256Mi" }
      limits   = { memory = "512Mi" }
    }
  })]

  depends_on = [aws_eks_addon.coredns]
}
