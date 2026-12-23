data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "this" {
  name     = "zta-detection"
  location = var.location
  tags     = { Project = "zero-trust-agentic", Stack = "detection", ManagedBy = "terraform" }
}

# --- The log store ----------------------------------------------------------------------------------------------
resource "azurerm_log_analytics_workspace" "this" {
  name                = "zta-logs"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  sku                 = "PerGB2018"
  retention_in_days   = 90
  daily_quota_gb      = var.daily_cap_gb
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "this" {
  workspace_id = azurerm_log_analytics_workspace.this.id
}

locals {
  tables = {
    audit = {
      name        = "ZTAAudit_CL"
      description = "The app's audit trail (services/audit.py): who did what, and was it allowed. A copy the app's database cannot reach."
      columns = {
        TimeGenerated = "dateTime", Session = "string", Pod = "string", Container = "string", Tenant = "string", Seq = "long",
        At            = "dateTime", Actor = "string", AgentId = "string", ThreadId = "string", Event = "string", Detail = "dynamic",
        KeyId         = "string", PrevHash = "string", Hash = "string"
      }
    }
    events = {
      name        = "ZTAEvents_CL"
      description = "Keycloak's events, OPA's decisions, Vault's audit device and Falco's alerts (column Source)."
      columns = {
        TimeGenerated = "dateTime", Session = "string", Source = "string", Pod = "string", Container = "string", Data = "dynamic"
      }
    }
  }

  # What the collector sends for both tables (deploy/log-shipper/files/select.lua).
  sent = {
    TimeGenerated = "datetime", Session = "string", Source = "string", Pod = "string", Container = "string", Row = "string"
  }
}

resource "azurerm_log_analytics_workspace_table_custom_log" "this" {
  for_each                = local.tables
  name                    = each.value.name
  workspace_id            = azurerm_log_analytics_workspace.this.id
  description             = each.value.description
  retention_in_days       = 90
  total_retention_in_days = var.keep_days

  dynamic "column" {
    for_each = each.value.columns
    content {
      name = column.key
      type = column.value
    }
  }
}

# --- The door the collector sends through ------------------------------------------------------------------------
resource "azurerm_monitor_data_collection_rule" "this" {
  name                = "zta-collector"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  kind                = "Direct"

  destinations {
    log_analytics {
      name                  = "logs"
      workspace_resource_id = azurerm_log_analytics_workspace.this.id
    }
  }

  dynamic "stream_declaration" {
    for_each = local.tables
    content {
      stream_name = "Custom-${stream_declaration.value.name}"
      dynamic "column" {
        for_each = local.sent
        content {
          name = column.key
          type = column.value
        }
      }
    }
  }

  dynamic "data_flow" {
    for_each = local.tables
    content {
      streams       = ["Custom-${data_flow.value.name}"]
      output_stream = "Custom-${data_flow.value.name}"
      destinations  = ["logs"]
      transform_kql = trimspace(file("${path.module}/transforms/${data_flow.key}.kql"))
    }
  }

  depends_on = [azurerm_log_analytics_workspace_table_custom_log.this]
}

# The collector's identity. It may write through this one rule and do nothing else: it can't read a log, change one or
# delete one. Its secret is made by infra/scripts/detection.sh and goes straight into AWS, never into Terraform.
resource "azuread_application" "collector" {
  display_name = "zta-log-shipper"
  owners       = [data.azurerm_client_config.current.object_id]
}

resource "azuread_service_principal" "collector" {
  client_id = azuread_application.collector.client_id
  owners    = [data.azurerm_client_config.current.object_id]
}

resource "azurerm_role_assignment" "collector" {
  scope                = azurerm_monitor_data_collection_rule.this.id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = azuread_service_principal.collector.object_id
  principal_type       = "ServicePrincipal"
}
