# The alarms. Each query is a file in rules/, tested in tests/test_detection.py with Microsoft's own query engine.
# docs/alerts.md says what each one means and what to do.
locals {
  rules = {
    refusals-by-one-person = {
      title = "One person was refused 10 times in 15 minutes", severity = "Medium", tactics = ["Discovery"], entity = "Actor"
    }
    refusals-in-one-conversation = {
      title = "The assistant was refused 4 times in one conversation", severity = "Medium", tactics = ["Execution"], entity = "Actor"
    }
    refresh-token-used-twice = {
      title = "A refresh token was used twice", severity = "High", tactics = ["CredentialAccess"], entity = "Actor"
    }
    kill-switch-pressed = {
      title = "Somebody pressed the kill switch", severity = "Medium", tactics = ["Impact"], entity = "Actor"
    }
    release-check-failed = {
      title = "A prompt, tool or detection model does not match the signed release", severity = "High", tactics = ["Persistence"], entity = "Actor"
    }
    planted-instructions-in-upload = {
      title = "An upload with instructions to the assistant was held back", severity = "Low", tactics = ["InitialAccess"], entity = "Actor"
    }
    audit-chain-broken = {
      title = "The audit chain has a gap", severity = "High", tactics = ["DefenseEvasion"], entity = "Actor", period = "PT6H"
    }
    failed-sign-ins = {
      title = "Many failed sign-ins from one address", severity = "Medium", tactics = ["CredentialAccess"], entity = "Address"
    }
    runtime-alert = {
      title = "Falco saw something unusual on the node", severity = "Medium", tactics = ["Execution"], entity = null
    }
  }
}

# A new table can be asked about only after a minute or two.
resource "time_sleep" "tables" {
  create_duration = "120s"
  depends_on      = [azurerm_log_analytics_workspace_table_custom_log.this, azurerm_sentinel_log_analytics_workspace_onboarding.this]
}

resource "azurerm_sentinel_alert_rule_scheduled" "this" {
  for_each                   = local.rules
  name                       = each.key
  display_name               = each.value.title
  description                = "What it means and what to do: docs/alerts.md"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.this.workspace_id
  severity                   = each.value.severity
  tactics                    = each.value.tactics
  query                      = file("${path.module}/rules/${each.key}.kql")
  query_frequency            = "PT5M"
  query_period               = lookup(each.value, "period", "PT15M")

  dynamic "entity_mapping" {
    for_each = each.value.entity == null ? [] : [each.value.entity]
    content {
      entity_type = entity_mapping.value == "Address" ? "IP" : "Account"
      field_mapping {
        identifier  = entity_mapping.value == "Address" ? "Address" : "Name"
        column_name = entity_mapping.value
      }
    }
  }

  # The queries look back further than five minutes, so one event is found up to three times: one incident for all.
  incident {
    create_incident_enabled = true
    grouping {
      enabled                = true
      lookback_duration      = "PT5H"
      entity_matching_method = "AllEntities"
    }
  }

  depends_on = [time_sleep.tables]
}

# --- The e-mail -------------------------------------------------------------------------------------------------
resource "azurerm_monitor_action_group" "owner" {
  name                = "zta-owner"
  resource_group_name = azurerm_resource_group.this.name
  short_name          = "zta-owner"

  email_receiver {
    name                    = "owner"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }
}

# Sentinel has no e-mail of its own, so this looks every 15 minutes for alerts its rules raised and mails one message per
# rule. About $0.50 a month.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "mail" {
  name                  = "zta-sentinel-alerts"
  display_name          = "zero-trust-agentic: Sentinel raised an alert"
  description           = "Open the incident in Microsoft Sentinel. What each alert means: docs/alerts.md"
  resource_group_name   = azurerm_resource_group.this.name
  location              = azurerm_resource_group.this.location
  scopes                = [azurerm_log_analytics_workspace.this.id]
  severity              = 2
  evaluation_frequency  = "PT15M"
  window_duration       = "PT15M"
  skip_query_validation = true # the table SecurityAlert appears with the first alert

  criteria {
    query                   = <<-KQL
      SecurityAlert
      | where ProviderName == "ASI Scheduled Alerts"
      | project TimeGenerated, AlertName, AlertSeverity
    KQL
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dimension {
      name     = "AlertName"
      operator = "Include"
      values   = ["*"]
    }
    dimension {
      name     = "AlertSeverity"
      operator = "Include"
      values   = ["*"]
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.owner.id]
    email_subject = "zero-trust-agentic: Sentinel raised an alert"
  }

  depends_on = [time_sleep.tables]
}
