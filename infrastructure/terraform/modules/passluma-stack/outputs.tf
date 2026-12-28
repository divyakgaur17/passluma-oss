output "api_endpoint" {
  description = "HTTPS API Gateway base URL."
  value       = local.api_origin
}

output "user_pool_id" {
  description = "Cognito User Pool ID."
  value       = aws_cognito_user_pool.accounts.id
}

output "extension_client_id" {
  description = "Cognito Extension App Client ID."
  value       = aws_cognito_user_pool_client.extension.id
}

output "trusted_browser_client_id" {
  description = "Cognito Trusted Browser App Client ID."
  value       = aws_cognito_user_pool_client.trusted_browser.id
}

output "mobile_client_id" {
  description = "Cognito Mobile App Client ID (iOS & Android)."
  value       = aws_cognito_user_pool_client.mobile.id
}

output "mobile_auth" {
  description = "Public production build configuration for @passluma/mobile."
  value = {
    region            = var.aws_region
    poolId            = aws_cognito_user_pool.accounts.id
    domainPrefix      = aws_cognito_user_pool_domain.accounts.domain
    clientId          = aws_cognito_user_pool_client.mobile.id
    profileEndpoint   = local.api_origin
    deviceEnrollment  = true
    deviceSessions    = true
    accountManagement = true
    vaultApi          = true
    vaultSync         = true
  }
}

output "extension_auth" {
  description = "Public extension build config JSON object for PASSLUMA_AUTH_CONFIG."
  value = merge({
    region                 = var.aws_region
    poolId                 = aws_cognito_user_pool.accounts.id
    domainPrefix           = aws_cognito_user_pool_domain.accounts.domain
    clientId               = aws_cognito_user_pool_client.extension.id
    profileEndpoint        = local.api_origin
    attachmentsEndpoint    = module.attachment_storage.endpoint
    deviceEnrollment       = true
    deviceSessions         = true
    accountManagement      = true
    vaultApi               = true
    vaultSync              = true
    vaultSharing           = true
    fileAttachments        = true
    inlineSignIn           = true
    emailAuthStart         = true
    browserSignIn          = true
    trustedBrowserClientId = aws_cognito_user_pool_client.trusted_browser.id
  }, var.turnstile_verify_url != null ? { turnstileVerifyUrl = var.turnstile_verify_url } : {}, var.share_custom_domain != null && var.share_custom_domain_certificate_issued ? { shareLinkOrigin = "https://${var.share_custom_domain}" } : {})
}

output "share_domain_setup" {
  description = "DNS records for ACM validation and API Gateway custom domain mapping for share_custom_domain."
  sensitive   = true
  value = var.share_custom_domain != null ? {
    domain = var.share_custom_domain
    acm_validation_records = [
      for opt in one(aws_acm_certificate.share_domain).domain_validation_options : {
        name  = opt.resource_record_name
        type  = opt.resource_record_type
        value = opt.resource_record_value
      }
    ]
    api_gateway_target_domain = var.share_custom_domain_certificate_issued ? one(aws_apigatewayv2_domain_name.share).domain_name_configuration[0].target_domain_name : null
  } : null
}

output "api_domain_setup" {
  description = "DNS records for ACM validation and API Gateway custom domain mapping for api_custom_domain."
  sensitive   = true
  value = var.api_custom_domain != null ? {
    domain = var.api_custom_domain
    acm_validation_records = [
      for opt in one(aws_acm_certificate.api_domain).domain_validation_options : {
        name  = opt.resource_record_name
        type  = opt.resource_record_type
        value = opt.resource_record_value
      }
    ]
    api_gateway_target_domain = var.api_custom_domain_certificate_issued ? one(aws_apigatewayv2_domain_name.api).domain_name_configuration[0].target_domain_name : null
  } : null
}

output "ses_domain_verification" {
  description = "SES domain identity verification and DKIM DNS records."
  sensitive   = true
  value = var.ses_domain != null && var.manage_ses_domain ? {
    domain              = one(aws_sesv2_email_identity.domain).email_identity
    arn                 = one(aws_sesv2_email_identity.domain).arn
    verified_for_send   = one(aws_sesv2_email_identity.domain).verified_for_sending_status
    verification_status = one(aws_sesv2_email_identity.domain).verification_status
    dkim_cname_records = [
      for token in one(one(aws_sesv2_email_identity.domain).dkim_signing_attributes).tokens : {
        host_fqdn = "${token}._domainkey.${var.ses_domain}"
        host      = "${token}._domainkey"
        type      = "CNAME"
        value     = "${token}.dkim.amazonses.com"
      }
    ]
  } : null
}

output "ses_email_setup" {
  description = "Production SES setup details and DNS records to publish."
  value = {
    configuration_set_name     = var.enable_ses_event_notifications ? one(aws_sesv2_configuration_set.email).configuration_set_name : null
    bounce_complaint_topic_arn = var.enable_ses_event_notifications ? one(aws_sns_topic.ses_events).arn : null
    mail_from_dns_records = var.ses_mail_from_domain != null && var.ses_domain != null ? [
      {
        name  = var.ses_mail_from_domain
        type  = "MX"
        value = "10 feedback-smtp.${var.aws_region}.amazonses.com"
      },
      {
        name  = var.ses_mail_from_domain
        type  = "TXT"
        value = "v=spf1 include:amazonses.com ~all"
      }
    ] : []
  }
}

output "stack_configuration" {
  description = "Non-sensitive infrastructure configuration summary for validation and tests."
  value = {
    profiles_deletion_protection        = aws_dynamodb_table.profiles.deletion_protection_enabled
    profiles_gsi_names                  = [for gsi in aws_dynamodb_table.profiles.global_secondary_index : gsi.name]
    api_throttling_rate_limit           = one(aws_apigatewayv2_stage.default.default_route_settings).throttling_rate_limit
    api_throttling_burst_limit          = one(aws_apigatewayv2_stage.default.default_route_settings).throttling_burst_limit
    api_cors_allow_origins              = one(aws_apigatewayv2_api.api.cors_configuration).allow_origins
    extension_callback_urls             = aws_cognito_user_pool_client.extension.callback_urls
    api_access_log_retention_days       = aws_cloudwatch_log_group.api_access.retention_in_days
    api_5xx_alarm_name                  = aws_cloudwatch_metric_alarm.api_5xx.alarm_name
    account_removal_status_index        = aws_lambda_function.account_removal.environment[0].variables["PROFILES_STATUS_INDEX"]
    cognito_pre_token_lambda_version    = try(one(one(aws_cognito_user_pool.accounts.lambda_config).pre_token_generation_config).lambda_version, null)
    email_auth_route_authorizations     = { for k, r in aws_apigatewayv2_route.email_auth : k => r.authorization_type }
    email_auth_turnstile_key_configured = nonsensitive(trimspace(lookup(aws_lambda_function.email_auth.environment[0].variables, "TURNSTILE_SECRET_KEY", "")) != "")
    auth_email_ticket_table_configured  = try(nonsensitive(trimspace(lookup(one(aws_lambda_function.auth_email_message).environment[0].variables, "DEVICE_ACCESS_TABLE", "")) != ""), false)
    public_route_throttles              = { for rs in aws_apigatewayv2_stage.default.route_settings : rs.route_key => rs.throttling_rate_limit }
  }
}
