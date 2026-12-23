# Bedrock Guardrails: a second, managed screen on uploaded documents, next to the app's own rules. The API calls
# ApplyGuardrail on each chunk before it is indexed (GUARDRAIL_PROVIDER=bedrock, services/ingest/screening.py); prompts
# and answers are not sent to it. Only the prompt-attack filter's verdict is used. Pay per use only.
resource "aws_bedrock_guardrail" "app" {
  name                      = "zta-app"
  description               = "Prompt-attack, harmful-content and secret/PII screen for the support assistant"
  blocked_input_messaging   = "This request was blocked by the safety screen."
  blocked_outputs_messaging = "The answer was withheld by the safety screen."

  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE" # prompt-attack filtering applies to input only
    }
    dynamic "filters_config" {
      for_each = ["HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT"]
      content {
        type            = filters_config.value
        input_strength  = "MEDIUM"
        output_strength = "MEDIUM"
      }
    }
    tier_config {
      tier_name = "CLASSIC"
    }
  }

  sensitive_information_policy_config {
    # Secrets and payment data never pass, in either direction.
    dynamic "pii_entities_config" {
      for_each = ["AWS_ACCESS_KEY", "AWS_SECRET_KEY", "CREDIT_DEBIT_CARD_NUMBER", "CREDIT_DEBIT_CARD_CVV", "PASSWORD", "US_SOCIAL_SECURITY_NUMBER"]
      content {
        type   = pii_entities_config.value
        action = "BLOCK"
      }
    }
    # Phone numbers are masked in answers (support tickets contain customers' numbers).
    pii_entities_config {
      type           = "PHONE"
      action         = "ANONYMIZE"
      input_action   = "NONE"
      output_action  = "ANONYMIZE"
      input_enabled  = false
      output_enabled = true
    }
  }
}

resource "aws_bedrock_guardrail_version" "app" {
  guardrail_arn = aws_bedrock_guardrail.app.guardrail_arn
  description   = "Version used by the app"
}
