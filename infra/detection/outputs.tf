# infra/session/logs.tf reads these from the state.
output "tenant_id" {
  value = data.azurerm_client_config.current.tenant_id
}

output "collector_client_id" {
  value = azuread_application.collector.client_id
}

output "ingestion_endpoint" {
  value = azurerm_monitor_data_collection_rule.this.logs_ingestion_endpoint
}

output "collection_rule_id" {
  value = azurerm_monitor_data_collection_rule.this.immutable_id
}

output "workspace_id" {
  description = "For queries from the command line: az monitor log-analytics query -w <this> --analytics-query ..."
  value       = azurerm_log_analytics_workspace.this.workspace_id
}
