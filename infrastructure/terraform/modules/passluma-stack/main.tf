terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

locals {
  prefix                = "passluma-${var.environment}"
  ses_prefix            = "arn:aws:ses:${var.aws_region}:${var.aws_account_id}:identity/"
  ses_identity          = trimprefix(var.ses_identity_arn, local.ses_prefix)
  triggers_bound        = var.inline_auth_pool_id != null && var.inline_auth_client_id != null && var.trusted_browser_client_id != null
  ses_configuration_set = one(aws_sesv2_configuration_set.email[*].configuration_set_name)
  ses_send_resources = concat(
    [var.ses_identity_arn],
    aws_sesv2_configuration_set.email[*].arn,
    var.ses_production_access ? [] : var.security_email_recipient_identity_arns,
  )
  api_logs_retention = var.log_retention_days
  api_origin         = var.api_custom_domain != null && var.api_custom_domain_certificate_issued ? "https://${var.api_custom_domain}" : aws_apigatewayv2_api.api.api_endpoint
  cloudflare_origin_secret_env = var.cloudflare_origin_secret != "" ? {
    CLOUDFLARE_ORIGIN_SECRET = var.cloudflare_origin_secret
  } : {}
  profile_zip         = "${var.lambda_dist_dir}/profile.zip"
  devices_zip         = "${var.lambda_dist_dir}/devices.zip"
  account_zip         = "${var.lambda_dist_dir}/account.zip"
  vault_zip           = "${var.lambda_dist_dir}/vault.zip"
  share_link_zip      = "${var.lambda_dist_dir}/share-link.zip"
  email_auth_zip      = "${var.lambda_dist_dir}/email-auth.zip"
  inline_auth_zip     = "${var.lambda_dist_dir}/inline-auth.zip"
  trusted_browser_zip = "${var.lambda_dist_dir}/trusted-browser.zip"
  auth_email_zip      = "${var.lambda_dist_dir}/auth-email-message.zip"
}

# ---------------------------------------------------------------------------
# Encryption keys (KMS) & SES domain identity
# ---------------------------------------------------------------------------

resource "aws_kms_key" "totp" {
  description             = "PassLuma ${var.environment} TOTP secret encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  lifecycle { prevent_destroy = true }
}

resource "aws_kms_key" "auth_email" {
  description             = "PassLuma ${var.environment} Cognito verification email codes"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  lifecycle { prevent_destroy = true }
}

resource "aws_kms_key" "sync_cursor" {
  description              = "PassLuma ${var.environment} sync cursor signing"
  customer_master_key_spec = "HMAC_256"
  key_usage                = "GENERATE_VERIFY_MAC"
  deletion_window_in_days  = 30
  lifecycle { prevent_destroy = true }
}

resource "aws_kms_key" "alerts" {
  description             = "PassLuma ${var.environment} SNS operational alert encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableAccountRootPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchAlarmsToUseKey"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        }
      },
      {
        Sid       = "AllowSESToEncryptEventNotifications"
        Effect    = "Allow"
        Principal = { Service = "ses.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        }
      },
    ]
  })
}

resource "aws_sesv2_email_identity" "domain" {
  count                  = var.ses_domain != null && var.manage_ses_domain ? 1 : 0
  email_identity         = var.ses_domain
  configuration_set_name = var.enable_ses_event_notifications ? one(aws_sesv2_configuration_set.email[*].configuration_set_name) : null
  dkim_signing_attributes {
    next_signing_key_length = "RSA_2048_BIT"
  }
  lifecycle { prevent_destroy = true }
}

resource "aws_sesv2_configuration_set" "email" {
  count                  = var.enable_ses_event_notifications ? 1 : 0
  configuration_set_name = "${local.prefix}-email"

  delivery_options {
    tls_policy = "OPTIONAL"
  }

  reputation_options {
    reputation_metrics_enabled = true
  }

  sending_options {
    sending_enabled = true
  }

  suppression_options {
    suppressed_reasons = ["BOUNCE", "COMPLAINT"]
  }
}

resource "aws_sesv2_email_identity_mail_from_attributes" "domain" {
  count                  = var.ses_mail_from_domain != null && var.ses_domain != null && var.manage_ses_domain ? 1 : 0
  email_identity         = one(aws_sesv2_email_identity.domain).email_identity
  mail_from_domain       = var.ses_mail_from_domain
  behavior_on_mx_failure = "USE_DEFAULT_VALUE"
}

resource "aws_sns_topic" "ses_events" {
  count             = var.enable_ses_event_notifications ? 1 : 0
  name              = "${local.prefix}-ses-events"
  kms_master_key_id = aws_kms_key.alerts.arn
}

resource "aws_sns_topic_policy" "ses_events" {
  count = var.enable_ses_event_notifications ? 1 : 0
  arn   = one(aws_sns_topic.ses_events).arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowSESToPublishConfigurationSetEvents"
      Effect    = "Allow"
      Principal = { Service = "ses.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = one(aws_sns_topic.ses_events).arn
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        ArnEquals    = { "aws:SourceArn" = one(aws_sesv2_configuration_set.email).arn }
      }
    }]
  })
}

resource "aws_sesv2_configuration_set_event_destination" "ses_events" {
  count                  = var.enable_ses_event_notifications ? 1 : 0
  configuration_set_name = one(aws_sesv2_configuration_set.email).configuration_set_name
  event_destination_name = "bounce-complaint-notifications"

  event_destination {
    sns_destination {
      topic_arn = one(aws_sns_topic.ses_events).arn
    }

    enabled              = true
    matching_event_types = ["BOUNCE", "COMPLAINT"]
  }

  depends_on = [aws_sns_topic_policy.ses_events]
}

resource "aws_sns_topic_subscription" "ses_events_email" {
  count     = var.enable_ses_event_notifications ? 1 : 0
  topic_arn = one(aws_sns_topic.ses_events).arn
  protocol  = "email"
  endpoint  = coalesce(var.ses_events_email, var.alert_email)
}

# ---------------------------------------------------------------------------
# Stateful DynamoDB storage (PITR, SSE, Deletion Protection, Sparse/Status GSI)
# ---------------------------------------------------------------------------

resource "aws_dynamodb_table" "profiles" {
  name                        = "${local.prefix}-profile"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "subject"
  deletion_protection_enabled = var.deletion_protection_enabled

  attribute {
    name = "subject"
    type = "S"
  }
  attribute {
    name = "accountStatus"
    type = "S"
  }

  global_secondary_index {
    name               = "accountStatus-index"
    hash_key           = "accountStatus"
    projection_type    = "INCLUDE"
    non_key_attributes = ["deletionShutdownAt", "deletionScheduledFor", "removalMarkerExpiresAt"]
  }

  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }

  on_demand_throughput {
    max_read_request_units  = 1000
    max_write_request_units = 500
  }
}

resource "aws_dynamodb_table" "devices" {
  name                        = "${local.prefix}-devices"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "subject"
  range_key                   = "deviceId"
  deletion_protection_enabled = var.deletion_protection_enabled

  attribute {
    name = "subject"
    type = "S"
  }
  attribute {
    name = "deviceId"
    type = "S"
  }

  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }

  on_demand_throughput {
    max_read_request_units  = 1000
    max_write_request_units = 500
  }
}

resource "aws_dynamodb_table" "device_access" {
  name                        = "${local.prefix}-device-access"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "subject"
  range_key                   = "recordId"
  deletion_protection_enabled = var.deletion_protection_enabled

  attribute {
    name = "subject"
    type = "S"
  }
  attribute {
    name = "recordId"
    type = "S"
  }

  ttl {
    attribute_name = "expiresAt"
    enabled        = true
  }

  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }

  on_demand_throughput {
    max_read_request_units  = 1000
    max_write_request_units = 1000
  }
}

resource "aws_dynamodb_table" "vaults" {
  name                        = "${local.prefix}-vaults"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "subject"
  deletion_protection_enabled = var.deletion_protection_enabled

  attribute {
    name = "subject"
    type = "S"
  }

  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }

  on_demand_throughput {
    max_read_request_units  = 1000
    max_write_request_units = 500
  }
}

resource "aws_dynamodb_table" "vault_sync" {
  name                        = "${local.prefix}-vault-sync"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "vaultKey"
  range_key                   = "entryKey"
  deletion_protection_enabled = var.deletion_protection_enabled

  attribute {
    name = "vaultKey"
    type = "S"
  }
  attribute {
    name = "entryKey"
    type = "S"
  }

  attribute {
    name = "cleanupQueue"
    type = "S"
  }

  attribute {
    name = "cleanupAt"
    type = "N"
  }

  global_secondary_index {
    name            = "attachment-cleanup"
    hash_key        = "cleanupQueue"
    range_key       = "cleanupAt"
    projection_type = "KEYS_ONLY"
  }

  ttl {
    attribute_name = "expiresAt"
    enabled        = true
  }

  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }

  on_demand_throughput {
    max_read_request_units  = 1000
    max_write_request_units = 1000
  }
}

resource "aws_dynamodb_table" "sharing" {
  name                        = "${local.prefix}-sharing"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "pk"
  range_key                   = "sk"
  deletion_protection_enabled = var.deletion_protection_enabled

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "ttlExpiresAt"
    enabled        = true
  }

  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }

  on_demand_throughput {
    max_read_request_units  = 1000
    max_write_request_units = 500
  }
}

module "attachment_storage" {
  source       = "../attachment-storage"
  bucket_name  = "${local.prefix}-attachments-${var.aws_account_id}"
  extension_id = var.extension_id
}

moved {
  from = aws_s3_bucket.attachments
  to   = module.attachment_storage.aws_s3_bucket.attachments
}

moved {
  from = aws_s3_bucket_public_access_block.attachments
  to   = module.attachment_storage.aws_s3_bucket_public_access_block.attachments
}

moved {
  from = aws_s3_bucket_ownership_controls.attachments
  to   = module.attachment_storage.aws_s3_bucket_ownership_controls.attachments
}

moved {
  from = aws_s3_bucket_server_side_encryption_configuration.attachments
  to   = module.attachment_storage.aws_s3_bucket_server_side_encryption_configuration.attachments
}

moved {
  from = aws_s3_bucket_lifecycle_configuration.attachments
  to   = module.attachment_storage.aws_s3_bucket_lifecycle_configuration.attachments
}

moved {
  from = aws_s3_bucket_cors_configuration.attachments
  to   = module.attachment_storage.aws_s3_bucket_cors_configuration.attachments
}

moved {
  from = aws_s3_bucket_policy.attachments
  to   = module.attachment_storage.aws_s3_bucket_policy.attachments
}

# ---------------------------------------------------------------------------
# Cognito Identity & Triggers
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "confirmation" {
  name              = "/aws/lambda/${local.prefix}-confirmation"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "confirmation" {
  name = "${local.prefix}-confirmation"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "confirmation" {
  role = aws_iam_role.confirmation.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "dynamodb:PutItem", Resource = aws_dynamodb_table.profiles.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.confirmation.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "confirmation" {
  function_name    = "${local.prefix}-confirmation"
  role             = aws_iam_role.confirmation.arn
  runtime          = "nodejs24.x"
  handler          = "confirm-profile.handler"
  filename         = local.profile_zip
  source_code_hash = filebase64sha256(local.profile_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = { PROFILES_TABLE = aws_dynamodb_table.profiles.name }
  }
  depends_on = [aws_iam_role_policy.confirmation]
}

resource "aws_cloudwatch_log_group" "inline_token_scopes" {
  count             = local.triggers_bound ? 1 : 0
  name              = "/aws/lambda/${local.prefix}-inline-token-scopes"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "inline_token_scopes" {
  count = local.triggers_bound ? 1 : 0
  name  = "${local.prefix}-inline-token-scopes"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "inline_token_scopes" {
  count = local.triggers_bound ? 1 : 0
  role  = one(aws_iam_role.inline_token_scopes).id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${one(aws_cloudwatch_log_group.inline_token_scopes).arn}:*" }]
  })
}

resource "aws_lambda_function" "inline_token_scopes" {
  count            = local.triggers_bound ? 1 : 0
  function_name    = "${local.prefix}-inline-token-scopes"
  role             = one(aws_iam_role.inline_token_scopes).arn
  handler          = "inline-token-scopes.handler"
  runtime          = "nodejs24.x"
  filename         = local.inline_auth_zip
  source_code_hash = filebase64sha256(local.inline_auth_zip)
  timeout          = 3
  memory_size      = 128
  environment {
    variables = merge(
      {
        INLINE_CLIENT_ID          = var.inline_auth_client_id
        TRUSTED_BROWSER_CLIENT_ID = var.trusted_browser_client_id
      },
      var.mobile_auth_client_id != null ? { MOBILE_CLIENT_ID = var.mobile_auth_client_id } : {},
    )
  }
  depends_on = [aws_iam_role_policy.inline_token_scopes]
}

resource "aws_lambda_permission" "inline_token_scopes" {
  count         = local.triggers_bound ? 1 : 0
  action        = "lambda:InvokeFunction"
  function_name = one(aws_lambda_function.inline_token_scopes).function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = "arn:aws:cognito-idp:${var.aws_region}:${var.aws_account_id}:userpool/${var.inline_auth_pool_id}"
  statement_id  = "InlineTokensOnlyFromUserPool"
}

resource "aws_cloudwatch_log_group" "trusted_browser" {
  count             = local.triggers_bound ? 1 : 0
  name              = "/aws/lambda/${local.prefix}-trusted-browser"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "trusted_browser" {
  count = local.triggers_bound ? 1 : 0
  name  = "${local.prefix}-trusted-browser"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "trusted_browser" {
  count = local.triggers_bound ? 1 : 0
  role  = one(aws_iam_role.trusted_browser).id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:ConditionCheckItem"], Resource = [aws_dynamodb_table.profiles.arn, aws_dynamodb_table.devices.arn, aws_dynamodb_table.vaults.arn] },
      { Effect = "Allow", Action = ["dynamodb:UpdateItem", "dynamodb:PutItem"], Resource = aws_dynamodb_table.device_access.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${one(aws_cloudwatch_log_group.trusted_browser).arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "trusted_browser" {
  count            = local.triggers_bound ? 1 : 0
  function_name    = "${local.prefix}-trusted-browser"
  role             = one(aws_iam_role.trusted_browser).arn
  handler          = "trusted-browser.handler"
  runtime          = "nodejs24.x"
  filename         = local.trusted_browser_zip
  source_code_hash = filebase64sha256(local.trusted_browser_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = {
      TRUSTED_BROWSER_CLIENT_ID      = var.trusted_browser_client_id
      PROFILES_TABLE                 = aws_dynamodb_table.profiles.name
      DEVICES_TABLE                  = aws_dynamodb_table.devices.name
      VAULTS_TABLE                   = aws_dynamodb_table.vaults.name
      DEVICE_ACCESS_TABLE            = aws_dynamodb_table.device_access.name
      ENABLE_VAULT_SYNC_ALL_ACCOUNTS = "true"
      SYNC_PILOT_SUBJECT             = "disabled"
    }
  }
  depends_on = [aws_iam_role_policy.trusted_browser]
}

resource "aws_lambda_permission" "trusted_browser" {
  count         = local.triggers_bound ? 1 : 0
  action        = "lambda:InvokeFunction"
  function_name = one(aws_lambda_function.trusted_browser).function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = "arn:aws:cognito-idp:${var.aws_region}:${var.aws_account_id}:userpool/${var.inline_auth_pool_id}"
  statement_id  = "TrustDevicesOnlyFromUserPool"
}

resource "aws_cloudwatch_log_group" "auth_email_message" {
  count             = local.triggers_bound ? 1 : 0
  name              = "/aws/lambda/${local.prefix}-auth-email-message"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "auth_email_message" {
  count = local.triggers_bound ? 1 : 0
  name  = "${local.prefix}-auth-email-message"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "auth_email_message" {
  count = local.triggers_bound ? 1 : 0
  role  = one(aws_iam_role.auth_email_message).id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${one(aws_cloudwatch_log_group.auth_email_message).arn}:*" },
      { Effect = "Allow", Action = ["kms:Decrypt"], Resource = aws_kms_key.auth_email.arn },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:DeleteItem"]
        Resource = aws_dynamodb_table.device_access.arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["auth#send#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      { Effect = "Allow", Action = ["ses:SendEmail"], Resource = local.ses_send_resources, Condition = { StringEquals = { "ses:FromAddress" = var.sender_email } } }
    ]
  })
}

resource "aws_lambda_function" "auth_email_message" {
  count            = local.triggers_bound ? 1 : 0
  function_name    = "${local.prefix}-auth-email-message"
  role             = one(aws_iam_role.auth_email_message).arn
  handler          = "auth-email-message.handler"
  runtime          = "nodejs24.x"
  filename         = local.auth_email_zip
  source_code_hash = filebase64sha256(local.auth_email_zip)
  timeout          = 5
  memory_size      = 128
  environment {
    variables = {
      SECURITY_EMAIL_FROM   = var.sender_email
      SES_CONFIGURATION_SET = local.ses_configuration_set
      AUTH_EMAIL_KMS_KEY    = aws_kms_key.auth_email.arn
      USER_POOL_ID          = var.inline_auth_pool_id
      DEVICE_ACCESS_TABLE   = aws_dynamodb_table.device_access.name
    }
  }
  depends_on = [aws_iam_role_policy.auth_email_message]
}

resource "aws_lambda_permission" "auth_email_message" {
  count          = local.triggers_bound ? 1 : 0
  action         = "lambda:InvokeFunction"
  function_name  = one(aws_lambda_function.auth_email_message).function_name
  principal      = "cognito-idp.amazonaws.com"
  source_arn     = "arn:aws:cognito-idp:${var.aws_region}:${var.aws_account_id}:userpool/${var.inline_auth_pool_id}"
  source_account = var.aws_account_id
  statement_id   = "MessageOnlyFromUserPool"
}

resource "aws_cognito_user_pool" "accounts" {
  name                     = local.prefix
  user_pool_tier           = "ESSENTIALS"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  deletion_protection      = var.deletion_protection_enabled ? "ACTIVE" : "INACTIVE"
  mfa_configuration        = "OFF"
  depends_on               = [aws_lambda_permission.inline_token_scopes, aws_lambda_permission.trusted_browser, aws_lambda_permission.auth_email_message]

  lambda_config {
    post_confirmation = aws_lambda_function.confirmation.arn
    kms_key_id        = local.triggers_bound ? aws_kms_key.auth_email.arn : null

    dynamic "custom_email_sender" {
      for_each = aws_lambda_function.auth_email_message
      content {
        lambda_arn     = custom_email_sender.value.arn
        lambda_version = "V1_0"
      }
    }

    define_auth_challenge          = one(aws_lambda_function.trusted_browser[*].arn)
    create_auth_challenge          = one(aws_lambda_function.trusted_browser[*].arn)
    verify_auth_challenge_response = one(aws_lambda_function.trusted_browser[*].arn)

    dynamic "pre_token_generation_config" {
      for_each = aws_lambda_function.inline_token_scopes
      content {
        lambda_arn     = pre_token_generation_config.value.arn
        lambda_version = "V2_0"
      }
    }
  }

  username_configuration { case_sensitive = false }
  sign_in_policy { allowed_first_auth_factors = ["EMAIL_OTP", "PASSWORD"] }
  account_recovery_setting {
    recovery_mechanism {
      name     = "admin_only"
      priority = 1
    }
  }
  user_attribute_update_settings {
    attributes_require_verification_before_update = ["email"]
  }
  email_configuration {
    email_sending_account = "DEVELOPER"
    source_arn            = var.ses_identity_arn
    from_email_address    = var.sender_email
    configuration_set     = local.ses_configuration_set
  }

  lifecycle {
    precondition {
      condition = startswith(var.ses_identity_arn, local.ses_prefix) && (
        lower(local.ses_identity) == lower(var.sender_email) ||
        lower(local.ses_identity) == lower(split("@", var.sender_email)[1])
      )
      error_message = "Use a verified SES identity in the pool region covering the sender email."
    }
    postcondition {
      condition     = var.inline_auth_pool_id == null || self.id == var.inline_auth_pool_id
      error_message = "inline_auth_pool_id must match the Cognito user pool ID."
    }
  }
}

resource "aws_lambda_permission" "cognito_confirmation" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.confirmation.function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = aws_cognito_user_pool.accounts.arn
  statement_id  = "ConfirmOnlyFromUserPool"
}

resource "aws_cognito_resource_server" "api" {
  identifier   = "passluma"
  name         = "PassLuma ${var.environment} API"
  user_pool_id = aws_cognito_user_pool.accounts.id

  scope {
    scope_name        = "profile.read"
    scope_description = "Read the signed-in user's profile"
  }
  scope {
    scope_name        = "devices.enroll"
    scope_description = "Register and approve browser devices"
  }
  scope {
    scope_name        = "account.manage"
    scope_description = "Manage devices, authenticator step-up, and account deletion"
  }
  scope {
    scope_name        = "vault.access"
    scope_description = "Access encrypted cloud vault envelopes and sync mutations"
  }
}

resource "aws_cognito_user_pool_domain" "accounts" {
  domain                = "${local.prefix}-${lower(split("_", aws_cognito_user_pool.accounts.id)[1])}"
  user_pool_id          = aws_cognito_user_pool.accounts.id
  managed_login_version = 2
}

resource "aws_cognito_user_pool_client" "extension" {
  name                                 = "${local.prefix}-chrome"
  user_pool_id                         = aws_cognito_user_pool.accounts.id
  generate_secret                      = false
  explicit_auth_flows                  = ["ALLOW_USER_AUTH"]
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = concat(["openid", "email"], [for scope in aws_cognito_resource_server.api.scope : "${aws_cognito_resource_server.api.identifier}/${scope.scope_name}"])
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["https://${var.extension_id}.chromiumapp.org/callback"]
  prevent_user_existence_errors        = "ENABLED"
  enable_token_revocation              = true
  access_token_validity                = 15
  id_token_validity                    = 15
  refresh_token_validity               = 14
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
  read_attributes  = ["email", "email_verified"]
  write_attributes = ["email"]

  lifecycle {
    postcondition {
      condition     = var.inline_auth_client_id == null || self.id == var.inline_auth_client_id
      error_message = "inline_auth_client_id must match the extension Cognito client ID."
    }
  }
}

resource "aws_cognito_user_pool_client" "trusted_browser" {
  name                          = "${local.prefix}-trusted-browser"
  user_pool_id                  = aws_cognito_user_pool.accounts.id
  generate_secret               = false
  explicit_auth_flows           = ["ALLOW_CUSTOM_AUTH"]
  prevent_user_existence_errors = "ENABLED"
  enable_token_revocation       = true
  access_token_validity         = 15
  id_token_validity             = 15
  refresh_token_validity        = 14
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
  read_attributes  = ["email", "email_verified"]
  write_attributes = ["email"]

  lifecycle {
    postcondition {
      condition     = var.trusted_browser_client_id == null || self.id == var.trusted_browser_client_id
      error_message = "trusted_browser_client_id must match the trusted-browser Cognito client ID."
    }
  }
}

resource "aws_cognito_user_pool_client" "mobile" {
  name                                 = "${local.prefix}-mobile"
  user_pool_id                         = aws_cognito_user_pool.accounts.id
  generate_secret                      = false
  explicit_auth_flows                  = ["ALLOW_USER_AUTH"]
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = concat(["openid", "email"], [for scope in aws_cognito_resource_server.api.scope : "${aws_cognito_resource_server.api.identifier}/${scope.scope_name}"])
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["passluma://auth/callback"]
  logout_urls                          = ["passluma://auth/logout"]
  prevent_user_existence_errors        = "ENABLED"
  enable_token_revocation              = true
  access_token_validity                = 15
  id_token_validity                    = 15
  refresh_token_validity               = 14
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
  read_attributes  = ["email", "email_verified"]
  write_attributes = ["email"]

  lifecycle {
    postcondition {
      condition     = var.mobile_auth_client_id == null || self.id == var.mobile_auth_client_id
      error_message = "mobile_auth_client_id must match the mobile Cognito client ID."
    }
  }
}

resource "aws_cognito_managed_login_branding" "accounts" {
  user_pool_id                = aws_cognito_user_pool.accounts.id
  client_id                   = aws_cognito_user_pool_client.extension.id
  use_cognito_provided_values = true
  depends_on                  = [aws_cognito_user_pool_domain.accounts]
}

# ---------------------------------------------------------------------------
# HTTP API Gateway v2 with Stage Throttling & Structured Access Logging
# ---------------------------------------------------------------------------

resource "aws_apigatewayv2_api" "api" {
  name                         = local.prefix
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = var.disable_execute_api_endpoint

  # API Gateway v2 rejects chrome-extension:// in allow_origins; all routes use Bearer+DPoP with credentials: omit (no cookies).
  cors_configuration {
    allow_origins = ["*"]
    allow_methods = ["GET", "POST", "PATCH", "DELETE", "OPTIONS"]
    allow_headers = [
      "authorization",
      "content-type",
      "dpop",
      "idempotency-key",
      "x-passluma-reader-version",
    ]
    max_age = 300
  }
}

resource "aws_acm_certificate" "share_domain" {
  count             = var.share_custom_domain != null ? 1 : 0
  domain_name       = var.share_custom_domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_apigatewayv2_domain_name" "share" {
  count       = var.share_custom_domain != null && var.share_custom_domain_certificate_issued ? 1 : 0
  domain_name = var.share_custom_domain

  domain_name_configuration {
    certificate_arn = one(aws_acm_certificate.share_domain).arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

resource "aws_apigatewayv2_api_mapping" "share" {
  count       = var.share_custom_domain != null && var.share_custom_domain_certificate_issued ? 1 : 0
  api_id      = aws_apigatewayv2_api.api.id
  domain_name = one(aws_apigatewayv2_domain_name.share).id
  stage       = aws_apigatewayv2_stage.default.id
}

resource "aws_acm_certificate" "api_domain" {
  count             = var.api_custom_domain != null ? 1 : 0
  domain_name       = var.api_custom_domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_apigatewayv2_domain_name" "api" {
  count       = var.api_custom_domain != null && var.api_custom_domain_certificate_issued ? 1 : 0
  domain_name = var.api_custom_domain

  domain_name_configuration {
    certificate_arn = one(aws_acm_certificate.api_domain).arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

resource "aws_apigatewayv2_api_mapping" "api" {
  count       = var.api_custom_domain != null && var.api_custom_domain_certificate_issued ? 1 : 0
  api_id      = aws_apigatewayv2_api.api.id
  domain_name = one(aws_apigatewayv2_domain_name.api).id
  stage       = aws_apigatewayv2_stage.default.id
}

resource "aws_apigatewayv2_authorizer" "account" {
  api_id           = aws_apigatewayv2_api.api.id
  name             = "${local.prefix}-account"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  jwt_configuration {
    issuer   = "https://${aws_cognito_user_pool.accounts.endpoint}"
    audience = [aws_cognito_user_pool_client.extension.id, aws_cognito_user_pool_client.trusted_browser.id, aws_cognito_user_pool_client.mobile.id]
  }
}

resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${local.prefix}"
  retention_in_days = local.api_logs_retention
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.api.id
  name        = "$default"
  auto_deploy = true

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format = jsonencode({
      requestId        = "$context.requestId"
      requestTime      = "$context.requestTime"
      domainName       = "$context.domainName"
      sourceIp         = "$context.identity.sourceIp"
      httpMethod       = "$context.httpMethod"
      routeKey         = "$context.routeKey"
      status           = "$context.status"
      responseLatency  = "$context.responseLatency"
      authorizerError  = "$context.authorizer.error"
      errorMessage     = "$context.error.message"
      integrationError = "$context.integrationErrorMessage"
    })
  }

  default_route_settings {
    throttling_burst_limit = var.api_throttling_burst_limit
    throttling_rate_limit  = var.api_throttling_rate_limit
  }

  route_settings {
    route_key              = "POST /api/v1/auth/email/challenge"
    throttling_rate_limit  = 10
    throttling_burst_limit = 20
  }

  route_settings {
    route_key              = "POST /api/v1/auth/email/start"
    throttling_rate_limit  = 10
    throttling_burst_limit = 20
  }

  route_settings {
    route_key              = "POST /api/v1/auth/email/verify"
    throttling_rate_limit  = 15
    throttling_burst_limit = 30
  }

  route_settings {
    route_key              = "GET /share"
    throttling_rate_limit  = 20
    throttling_burst_limit = 40
  }

  route_settings {
    route_key              = "POST /share/open"
    throttling_rate_limit  = 15
    throttling_burst_limit = 30
  }
}

# ---------------------------------------------------------------------------
# API Lambdas & Scoped Routes
# ---------------------------------------------------------------------------

# 1. Profile read
resource "aws_cloudwatch_log_group" "profile" {
  name              = "/aws/lambda/${local.prefix}-profile"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "profile" {
  name = "${local.prefix}-profile"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "profile" {
  role = aws_iam_role.profile.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "dynamodb:GetItem", Resource = [aws_dynamodb_table.profiles.arn, aws_dynamodb_table.device_access.arn] },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.profile.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "profile" {
  function_name    = "${local.prefix}-profile"
  role             = aws_iam_role.profile.arn
  runtime          = "nodejs24.x"
  handler          = "profile.handler"
  filename         = local.profile_zip
  source_code_hash = filebase64sha256(local.profile_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = merge(
      {
        POOL_ISSUER               = "https://${aws_cognito_user_pool.accounts.endpoint}"
        APP_CLIENT_ID             = aws_cognito_user_pool_client.extension.id
        TRUSTED_BROWSER_CLIENT_ID = aws_cognito_user_pool_client.trusted_browser.id
        MOBILE_CLIENT_ID          = aws_cognito_user_pool_client.mobile.id
        PROFILES_TABLE            = aws_dynamodb_table.profiles.name
        DEVICE_ACCESS_TABLE       = aws_dynamodb_table.device_access.name
      },
      local.cloudflare_origin_secret_env,
    )
  }
  depends_on = [aws_iam_role_policy.profile]
}

resource "aws_apigatewayv2_integration" "profile" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.profile.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "profile" {
  api_id               = aws_apigatewayv2_api.api.id
  route_key            = "GET /api/v1/user/me"
  target               = "integrations/${aws_apigatewayv2_integration.profile.id}"
  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.account.id
  authorization_scopes = ["passluma/profile.read"]
  depends_on           = [aws_lambda_permission.profile]
}

resource "aws_lambda_permission" "profile" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.profile.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}/$default/GET/api/v1/user/me"
  statement_id  = "ProfileGetFromApi"
}

# 2. Email Auth Start & Verify (uniform pre-auth, Turnstile supported)
resource "aws_cloudwatch_log_group" "email_auth" {
  name              = "/aws/lambda/${local.prefix}-email-auth"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "email_auth" {
  name = "${local.prefix}-email-auth"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "email_auth" {
  role = aws_iam_role.email_auth.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["cognito-idp:AdminGetUser"], Resource = aws_cognito_user_pool.accounts.arn },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"]
        Resource = aws_dynamodb_table.device_access.arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["rate#*", "auth#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.email_auth.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "email_auth" {
  function_name    = "${local.prefix}-email-auth"
  role             = aws_iam_role.email_auth.arn
  handler          = "email-auth.handler"
  runtime          = "nodejs24.x"
  filename         = local.email_auth_zip
  source_code_hash = filebase64sha256(local.email_auth_zip)
  timeout          = 15
  memory_size      = 256
  environment {
    variables = merge(
      {
        USER_POOL_ID               = aws_cognito_user_pool.accounts.id
        APP_CLIENT_ID              = aws_cognito_user_pool_client.extension.id
        MOBILE_APP_CLIENT_ID       = aws_cognito_user_pool_client.mobile.id
        DEVICE_ACCESS_TABLE        = aws_dynamodb_table.device_access.name
        APPLE_APP_ID               = var.apple_app_id
        APPLE_APP_ATTEST_ALLOW_DEV = var.apple_app_attest_allow_dev ? "true" : "false"
        ANDROID_PACKAGE_NAME       = var.android_package_name
      },
      var.turnstile_secret_key != "" ? { TURNSTILE_SECRET_KEY = var.turnstile_secret_key } : {},
      var.turnstile_verify_url != null ? { TURNSTILE_EXPECTED_HOSTNAME = split("/", trimprefix(var.turnstile_verify_url, "https://"))[0] } : {},
      var.play_integrity_service_account_json != "" ? { PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON = var.play_integrity_service_account_json } : {},
      local.cloudflare_origin_secret_env,
    )
  }
  depends_on = [aws_iam_role_policy.email_auth]
}

resource "aws_apigatewayv2_integration" "email_auth" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.email_auth.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "email_auth" {
  for_each = {
    "POST /api/v1/auth/email/challenge" = { id = "EmailAuthChallengeFromApi", arn = "/$default/POST/api/v1/auth/email/challenge" }
    "POST /api/v1/auth/email/start"     = { id = "EmailAuthStartFromApi", arn = "/$default/POST/api/v1/auth/email/start" }
    "POST /api/v1/auth/email/verify"    = { id = "EmailAuthVerifyFromApi", arn = "/$default/POST/api/v1/auth/email/verify" }
  }
  api_id             = aws_apigatewayv2_api.api.id
  route_key          = each.key
  target             = "integrations/${aws_apigatewayv2_integration.email_auth.id}"
  authorization_type = "NONE"
  depends_on         = [aws_lambda_permission.email_auth]
}

resource "aws_lambda_permission" "email_auth" {
  for_each = {
    "EmailAuthChallengeFromApi" = "/$default/POST/api/v1/auth/email/challenge"
    "EmailAuthStartFromApi"     = "/$default/POST/api/v1/auth/email/start"
    "EmailAuthVerifyFromApi"    = "/$default/POST/api/v1/auth/email/verify"
  }
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.email_auth.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}${each.value}"
  statement_id  = each.key
}

# 3. Device Enrollment & Sessions
resource "aws_cloudwatch_log_group" "device_enrollment" {
  name              = "/aws/lambda/${local.prefix}-device-enrollment"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "device_enrollment" {
  name = "${local.prefix}-device-enrollment"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "device_enrollment" {
  role = aws_iam_role.device_enrollment.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.profiles.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:ConditionCheckItem", "dynamodb:UpdateItem"], Resource = aws_dynamodb_table.devices.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.device_access.arn },
      { Effect = "Allow", Action = ["cognito-idp:AdminGetUser"], Resource = aws_cognito_user_pool.accounts.arn },
      { Effect = "Allow", Action = ["ses:SendEmail"], Resource = local.ses_send_resources, Condition = { StringEquals = { "ses:FromAddress" = var.sender_email } } },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.device_enrollment.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "device_enrollment" {
  function_name    = "${local.prefix}-device-enrollment"
  role             = aws_iam_role.device_enrollment.arn
  handler          = "device-enrollment.handler"
  runtime          = "nodejs24.x"
  filename         = local.devices_zip
  source_code_hash = filebase64sha256(local.devices_zip)
  timeout          = 10
  memory_size      = 256
  environment {
    variables = merge(
      {
        USER_POOL_ID              = aws_cognito_user_pool.accounts.id
        SECURITY_EMAIL_FROM       = var.sender_email
        SES_CONFIGURATION_SET     = local.ses_configuration_set
        PROFILES_TABLE            = aws_dynamodb_table.profiles.name
        DEVICES_TABLE             = aws_dynamodb_table.devices.name
        DEVICE_ACCESS_TABLE       = aws_dynamodb_table.device_access.name
        DEVICE_API_ORIGIN         = local.api_origin
        APP_CLIENT_ID             = aws_cognito_user_pool_client.extension.id
        TRUSTED_BROWSER_CLIENT_ID = aws_cognito_user_pool_client.trusted_browser.id
        MOBILE_CLIENT_ID          = aws_cognito_user_pool_client.mobile.id
        POOL_ISSUER               = "https://${aws_cognito_user_pool.accounts.endpoint}"
      },
      local.cloudflare_origin_secret_env,
    )
  }
  depends_on = [aws_iam_role_policy.device_enrollment]
}

resource "aws_apigatewayv2_integration" "device_enrollment" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.device_enrollment.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "device_enrollment" {
  for_each = {
    "/api/v1/devices/register"           = "RegisterFirstDevice"
    "/api/v1/devices/register/challenge" = "IssueFirstDeviceChallenge"
    "/api/v1/devices/session"            = "OpenDeviceSession"
    "/api/v1/devices/approval/request"   = "RequestDeviceApproval"
    "/api/v1/devices/approval/confirm"   = "ApproveDevice"
  }
  api_id               = aws_apigatewayv2_api.api.id
  route_key            = "POST ${each.key}"
  target               = "integrations/${aws_apigatewayv2_integration.device_enrollment.id}"
  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.account.id
  authorization_scopes = ["passluma/devices.enroll"]
  depends_on           = [aws_lambda_permission.device_enrollment]
}

resource "aws_lambda_permission" "device_enrollment" {
  for_each = {
    "/api/v1/devices/register"           = "RegisterFirstDevice"
    "/api/v1/devices/register/challenge" = "IssueFirstDeviceChallenge"
    "/api/v1/devices/session"            = "OpenDeviceSession"
    "/api/v1/devices/approval/request"   = "RequestDeviceApproval"
    "/api/v1/devices/approval/confirm"   = "ApproveDevice"
  }
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.device_enrollment.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}/$default/POST${each.key}"
  statement_id  = each.value
}

# 4. Account Management & Scheduled Account Deletion (GSI-backed)
resource "aws_cloudwatch_log_group" "account_management" {
  name              = "/aws/lambda/${local.prefix}-account-management"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "account_management" {
  name = "${local.prefix}-account-management"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "account_management" {
  role = aws_iam_role.account_management.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.profiles.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.devices.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.device_access.arn },
      { Effect = "Allow", Action = ["kms:Encrypt", "kms:Decrypt"], Resource = aws_kms_key.totp.arn, Condition = { StringEquals = { "kms:EncryptionContext:PassLumaPurpose" = "totp-secret" } } },
      { Effect = "Allow", Action = ["cognito-idp:AdminUserGlobalSignOut", "cognito-idp:AdminDisableUser"], Resource = aws_cognito_user_pool.accounts.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.account_management.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "account_management" {
  function_name    = "${local.prefix}-account-management"
  role             = aws_iam_role.account_management.arn
  handler          = "account-management.handler"
  runtime          = "nodejs24.x"
  filename         = local.account_zip
  source_code_hash = filebase64sha256(local.account_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = merge(
      {
        PROFILES_TABLE                 = aws_dynamodb_table.profiles.name
        DEVICES_TABLE                  = aws_dynamodb_table.devices.name
        DEVICE_ACCESS_TABLE            = aws_dynamodb_table.device_access.name
        DEVICE_API_ORIGIN              = local.api_origin
        APP_CLIENT_ID                  = aws_cognito_user_pool_client.extension.id
        TRUSTED_BROWSER_CLIENT_ID      = aws_cognito_user_pool_client.trusted_browser.id
        MOBILE_CLIENT_ID               = aws_cognito_user_pool_client.mobile.id
        POOL_ISSUER                    = "https://${aws_cognito_user_pool.accounts.endpoint}"
        TOTP_KMS_KEY_ID                = aws_kms_key.totp.arn
        USER_POOL_ID                   = aws_cognito_user_pool.accounts.id
        ACCOUNT_REMOVAL_WORKER_ENABLED = tostring(var.enable_account_removal_worker)
      },
      local.cloudflare_origin_secret_env,
    )
  }
  depends_on = [aws_iam_role_policy.account_management]
}

resource "aws_apigatewayv2_integration" "account_management" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.account_management.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

locals {
  account_management_routes = {
    "GET /api/v1/account/events"             = { id = "AccountEvents", arn = "/$default/GET/api/v1/account/events" }
    "POST /api/v1/account/notifications"     = { id = "AccountNotificationsPut", arn = "/$default/POST/api/v1/account/notifications" }
    "GET /api/v1/devices"                    = { id = "ListDevices", arn = "/$default/GET/api/v1/devices" }
    "POST /api/v1/devices/{deviceId}/revoke" = { id = "RevokeDevice", arn = "/$default/POST/api/v1/devices/*/revoke" }
    "POST /api/v1/authenticator/enroll"      = { id = "EnrollAuthenticator", arn = "/$default/POST/api/v1/authenticator/enroll" }
    "POST /api/v1/authenticator/confirm"     = { id = "ConfirmAuthenticator", arn = "/$default/POST/api/v1/authenticator/confirm" }
    "POST /api/v1/authenticator/verify"      = { id = "VerifyAuthenticator", arn = "/$default/POST/api/v1/authenticator/verify" }
    "POST /api/v1/authenticator/disable"     = { id = "DisableAuthenticator", arn = "/$default/POST/api/v1/authenticator/disable" }
    "DELETE /api/v1/user/me"                 = { id = "DeleteAccount", arn = "/$default/DELETE/api/v1/user/me" }
  }
}

resource "aws_apigatewayv2_route" "account_management" {
  for_each             = local.account_management_routes
  api_id               = aws_apigatewayv2_api.api.id
  route_key            = each.key
  target               = "integrations/${aws_apigatewayv2_integration.account_management.id}"
  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.account.id
  authorization_scopes = ["passluma/account.manage"]
  depends_on           = [aws_lambda_permission.account_management]
}

resource "aws_lambda_permission" "account_management" {
  for_each      = local.account_management_routes
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.account_management.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}${each.value.arn}"
  statement_id  = each.value.id
}

resource "aws_cloudwatch_log_group" "account_removal" {
  name              = "/aws/lambda/${local.prefix}-account-removal"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "account_removal" {
  name = "${local.prefix}-account-removal"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "account_removal" {
  role = aws_iam_role.account_removal.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"], Resource = aws_dynamodb_table.profiles.arn },
      { Effect = "Allow", Action = ["dynamodb:Query"], Resource = "${aws_dynamodb_table.profiles.arn}/index/accountStatus-index" },
      { Effect = "Allow", Action = ["dynamodb:Query", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"], Resource = [aws_dynamodb_table.devices.arn, aws_dynamodb_table.device_access.arn, aws_dynamodb_table.vault_sync.arn] },
      { Effect = "Allow", Action = ["dynamodb:Query", "dynamodb:DeleteItem", "dynamodb:UpdateItem"], Resource = aws_dynamodb_table.sharing.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:DeleteItem"], Resource = aws_dynamodb_table.vaults.arn },
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = module.attachment_storage.arn, Condition = { StringLike = { "s3:prefix" = ["attachments/*", "attachments-staging/*"] } } },
      { Effect = "Allow", Action = ["s3:DeleteObject"], Resource = ["${module.attachment_storage.arn}/attachments/*", "${module.attachment_storage.arn}/attachments-staging/*"] },
      { Effect = "Allow", Action = ["cognito-idp:AdminUserGlobalSignOut", "cognito-idp:AdminDisableUser", "cognito-idp:AdminDeleteUser"], Resource = aws_cognito_user_pool.accounts.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.account_removal.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "account_removal" {
  function_name    = "${local.prefix}-account-removal"
  role             = aws_iam_role.account_removal.arn
  handler          = "account-deletion.handler"
  runtime          = "nodejs24.x"
  filename         = local.account_zip
  source_code_hash = filebase64sha256(local.account_zip)
  timeout          = 300
  memory_size      = 256
  environment {
    variables = {
      PROFILES_TABLE        = aws_dynamodb_table.profiles.name
      PROFILES_STATUS_INDEX = "accountStatus-index"
      DEVICES_TABLE         = aws_dynamodb_table.devices.name
      DEVICE_ACCESS_TABLE   = aws_dynamodb_table.device_access.name
      VAULTS_TABLE          = aws_dynamodb_table.vaults.name
      SYNC_TABLE            = aws_dynamodb_table.vault_sync.name
      SHARING_TABLE         = aws_dynamodb_table.sharing.name
      ATTACHMENTS_BUCKET    = module.attachment_storage.id
      USER_POOL_ID          = aws_cognito_user_pool.accounts.id
    }
  }
  depends_on = [aws_iam_role_policy.account_removal]
}

resource "aws_scheduler_schedule_group" "account_removal" {
  count = var.enable_account_removal_worker ? 1 : 0
  name  = "${local.prefix}-account-removal"
}

resource "aws_iam_role" "account_removal_scheduler" {
  count = var.enable_account_removal_worker ? 1 : 0
  name  = "${local.prefix}-account-removal-scheduler"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "scheduler.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
        ArnEquals    = { "aws:SourceArn" = one(aws_scheduler_schedule_group.account_removal).arn }
      }
    }]
  })
}

resource "aws_iam_role_policy" "account_removal_scheduler" {
  count = var.enable_account_removal_worker ? 1 : 0
  role  = one(aws_iam_role.account_removal_scheduler).id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.account_removal.arn }]
  })
}

resource "aws_scheduler_schedule" "account_removal" {
  count               = var.enable_account_removal_worker ? 1 : 0
  name                = "${local.prefix}-account-removal"
  group_name          = one(aws_scheduler_schedule_group.account_removal).name
  schedule_expression = "rate(15 minutes)"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_lambda_function.account_removal.arn
    role_arn = one(aws_iam_role.account_removal_scheduler).arn
  }
  depends_on = [aws_iam_role_policy.account_removal_scheduler]
}

# 5. Vault & Sync API Lambda
resource "aws_cloudwatch_log_group" "vault" {
  name              = "/aws/lambda/${local.prefix}-vault"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "vault" {
  name = "${local.prefix}-vault"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "vault" {
  role = aws_iam_role.vault.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.profiles.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.devices.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.device_access.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = aws_dynamodb_table.vaults.arn },
      { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"], Resource = [aws_dynamodb_table.vault_sync.arn, aws_dynamodb_table.sharing.arn] },
      { Effect = "Allow", Action = ["dynamodb:Query"], Resource = "${aws_dynamodb_table.vault_sync.arn}/index/attachment-cleanup" },
      { Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"], Resource = ["${module.attachment_storage.arn}/attachments/*", "${module.attachment_storage.arn}/attachments-staging/*"] },
      { Effect = "Allow", Action = ["kms:Decrypt"], Resource = aws_kms_key.totp.arn, Condition = { StringEquals = { "kms:EncryptionContext:PassLumaPurpose" = "totp-secret" } } },
      { Effect = "Allow", Action = ["kms:GenerateMac"], Resource = aws_kms_key.sync_cursor.arn },
      { Effect = "Allow", Action = ["cognito-idp:AdminGetUser"], Resource = aws_cognito_user_pool.accounts.arn },
      { Effect = "Allow", Action = ["ses:SendEmail"], Resource = local.ses_send_resources, Condition = { StringEquals = { "ses:FromAddress" = var.sender_email } } },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.vault.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "vault" {
  function_name    = "${local.prefix}-vault"
  role             = aws_iam_role.vault.arn
  handler          = "vault.handler"
  runtime          = "nodejs24.x"
  filename         = local.vault_zip
  source_code_hash = filebase64sha256(local.vault_zip)
  timeout          = 10
  memory_size      = 512
  environment {
    variables = merge(
      {
        USER_POOL_ID                   = aws_cognito_user_pool.accounts.id
        SECURITY_EMAIL_FROM            = var.sender_email
        SES_CONFIGURATION_SET          = local.ses_configuration_set
        PROFILES_TABLE                 = aws_dynamodb_table.profiles.name
        DEVICES_TABLE                  = aws_dynamodb_table.devices.name
        DEVICE_ACCESS_TABLE            = aws_dynamodb_table.device_access.name
        VAULTS_TABLE                   = aws_dynamodb_table.vaults.name
        SYNC_TABLE                     = aws_dynamodb_table.vault_sync.name
        SHARING_TABLE                  = aws_dynamodb_table.sharing.name
        ATTACHMENTS_BUCKET             = module.attachment_storage.id
        SYNC_CURSOR_KMS_KEY            = aws_kms_key.sync_cursor.arn
        ENABLE_VAULT_SYNC_ALL_ACCOUNTS = "true"
        ENABLE_BROWSER_SIGN_IN         = "true"
        DEVICE_API_ORIGIN              = local.api_origin
        APP_CLIENT_ID                  = aws_cognito_user_pool_client.extension.id
        TRUSTED_BROWSER_CLIENT_ID      = aws_cognito_user_pool_client.trusted_browser.id
        MOBILE_CLIENT_ID               = aws_cognito_user_pool_client.mobile.id
        POOL_ISSUER                    = "https://${aws_cognito_user_pool.accounts.endpoint}"
        TOTP_KMS_KEY_ID                = aws_kms_key.totp.arn
      },
      local.cloudflare_origin_secret_env,
      var.sync_hub_url != "" && var.sync_hub_secret != "" ? {
        SYNC_HUB_URL    = var.sync_hub_url
        SYNC_HUB_SECRET = var.sync_hub_secret
      } : {},
    )
  }
  depends_on = [aws_iam_role_policy.vault]
}

resource "aws_cloudwatch_event_rule" "attachment_cleanup" {
  name                = "${local.prefix}-attachment-cleanup"
  schedule_expression = "rate(1 minute)"
}

resource "aws_cloudwatch_event_target" "attachment_cleanup" {
  rule  = aws_cloudwatch_event_rule.attachment_cleanup.name
  arn   = aws_lambda_function.vault.arn
  input = jsonencode({ task = "sweep-attachments" })

  depends_on = [aws_lambda_permission.attachment_cleanup]
}

resource "aws_lambda_permission" "attachment_cleanup" {
  statement_id  = "RunScheduledAttachmentCleanup"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.vault.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.attachment_cleanup.arn
}

resource "aws_apigatewayv2_integration" "vault" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.vault.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

locals {
  vault_routes = {
    "POST /api/v1/vault/initialize"         = { id = "InitializeVault", arn = "/$default/POST/api/v1/vault/initialize" }
    "GET /api/v1/vault"                     = { id = "GetVault", arn = "/$default/GET/api/v1/vault" }
    "PATCH /api/v1/vault/key-envelope"      = { id = "UpdateVaultKeyEnvelope", arn = "/$default/PATCH/api/v1/vault/key-envelope" }
    "POST /api/v1/vault/rotate-key"         = { id = "RotateVaultKey", arn = "/$default/POST/api/v1/vault/rotate-key" }
    "POST /api/v1/vault/recovery-envelope"  = { id = "RotateVaultRecoveryEnvelope", arn = "/$default/POST/api/v1/vault/recovery-envelope" }
    "POST /api/v1/vault/recovery/challenge" = { id = "RequestVaultRecoveryChallenge", arn = "/$default/POST/api/v1/vault/recovery/challenge" }
    "POST /api/v1/vault/recovery/enroll"    = { id = "EnrollVaultRecoveryDevice", arn = "/$default/POST/api/v1/vault/recovery/enroll" }
    "POST /api/v1/vault/browser/challenge"  = { id = "RequestVaultBrowserChallenge", arn = "/$default/POST/api/v1/vault/browser/challenge" }
    "POST /api/v1/vault/browser/enroll"     = { id = "EnrollVaultPasswordDevice", arn = "/$default/POST/api/v1/vault/browser/enroll" }
    "GET /api/v1/sync/pull"                 = { id = "PullVaultSync", arn = "/$default/GET/api/v1/sync/pull" }
    "POST /api/v1/sync/push"                = { id = "PushVaultSync", arn = "/$default/POST/api/v1/sync/push" }
    "GET /api/v1/attachments/quota"         = { id = "GetAttachmentQuota", arn = "/$default/GET/api/v1/attachments/quota" }
    "POST /api/v1/attachments/upload-url"   = { id = "IssueAttachmentUploadUrl", arn = "/$default/POST/api/v1/attachments/upload-url" }
    "POST /api/v1/attachments/complete"     = { id = "CompleteAttachmentUpload", arn = "/$default/POST/api/v1/attachments/complete" }
    "POST /api/v1/attachments/download-url" = { id = "IssueAttachmentDownloadUrl", arn = "/$default/POST/api/v1/attachments/download-url" }
    "POST /api/v1/attachments/delete"       = { id = "DeleteAttachment", arn = "/$default/POST/api/v1/attachments/delete" }
    "POST /api/v1/sharing/links"            = { id = "CreateSharingLink", arn = "/$default/POST/api/v1/sharing/links" }
    "GET /api/v1/sharing/links"             = { id = "ListSharingLinks", arn = "/$default/GET/api/v1/sharing/links" }
    "POST /api/v1/sharing/links/revoke"     = { id = "RevokeSharingLink", arn = "/$default/POST/api/v1/sharing/links/revoke" }
    "GET /api/v1/sharing/identity"          = { id = "GetSharingIdentity", arn = "/$default/GET/api/v1/sharing/identity" }
    "POST /api/v1/sharing/identity"         = { id = "PutSharingIdentity", arn = "/$default/POST/api/v1/sharing/identity" }
    "POST /api/v1/sharing/recipient/lookup" = { id = "LookupSharingRecipient", arn = "/$default/POST/api/v1/sharing/recipient/lookup" }
    "GET /api/v1/sharing/shares"            = { id = "ListShares", arn = "/$default/GET/api/v1/sharing/shares" }
    "POST /api/v1/sharing/shares"           = { id = "CreateShare", arn = "/$default/POST/api/v1/sharing/shares" }
    "POST /api/v1/sharing/shares/respond"   = { id = "RespondToShare", arn = "/$default/POST/api/v1/sharing/shares/respond" }
    "PATCH /api/v1/sharing/shares/item"     = { id = "UpdateSharedItem", arn = "/$default/PATCH/api/v1/sharing/shares/item" }
    "PATCH /api/v1/sharing/shares/access"   = { id = "UpdateShareAccess", arn = "/$default/PATCH/api/v1/sharing/shares/access" }
    "POST /api/v1/sharing/shares/revoke"    = { id = "RevokeShare", arn = "/$default/POST/api/v1/sharing/shares/revoke" }
    "POST /api/v1/sharing/shares/history"   = { id = "GetShareHistory", arn = "/$default/POST/api/v1/sharing/shares/history" }
  }
}

# 6. Dedicated Least-Privilege Public Share-Link Lambda
resource "aws_cloudwatch_log_group" "share_link" {
  name              = "/aws/lambda/${local.prefix}-share-link"
  retention_in_days = local.api_logs_retention
}

resource "aws_iam_role" "share_link" {
  name = "${local.prefix}-share-link"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "share_link" {
  role = aws_iam_role.share_link.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:DeleteItem"]
        Resource = aws_dynamodb_table.sharing.arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["LINK#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.device_access.arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["rate#share-open#*"] }
          Null                      = { "dynamodb:LeadingKeys" = "false" }
        }
      },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.share_link.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "share_link" {
  function_name    = "${local.prefix}-share-link"
  role             = aws_iam_role.share_link.arn
  handler          = "share-link.handler"
  runtime          = "nodejs24.x"
  filename         = local.share_link_zip
  source_code_hash = filebase64sha256(local.share_link_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = merge(
      {
        SHARING_TABLE       = aws_dynamodb_table.sharing.name
        DEVICE_ACCESS_TABLE = aws_dynamodb_table.device_access.name
      },
      var.share_custom_domain != null && var.share_custom_domain_certificate_issued ? { SHARE_ALLOWED_HOST = var.share_custom_domain } : {},
      local.cloudflare_origin_secret_env,
    )
  }
  depends_on = [aws_iam_role_policy.share_link]
}

resource "aws_apigatewayv2_integration" "share_link" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.share_link.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

locals {
  public_link_routes = {
    "GET /share"       = { id = "ShareLinkPage", arn = "/$default/GET/share" }
    "POST /share/open" = { id = "OpenShareLink", arn = "/$default/POST/share/open" }
  }
}

resource "aws_apigatewayv2_route" "public_link" {
  for_each           = local.public_link_routes
  api_id             = aws_apigatewayv2_api.api.id
  route_key          = each.key
  target             = "integrations/${aws_apigatewayv2_integration.share_link.id}"
  authorization_type = "NONE"
  depends_on         = [aws_lambda_permission.public_link]
}

resource "aws_lambda_permission" "public_link" {
  for_each      = local.public_link_routes
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.share_link.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}${each.value.arn}"
  statement_id  = each.value.id
}

resource "aws_apigatewayv2_route" "vault" {
  for_each             = local.vault_routes
  api_id               = aws_apigatewayv2_api.api.id
  route_key            = each.key
  target               = "integrations/${aws_apigatewayv2_integration.vault.id}"
  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.account.id
  authorization_scopes = ["passluma/vault.access"]
  depends_on           = [aws_lambda_permission.vault]
}

resource "aws_lambda_permission" "vault" {
  for_each      = local.vault_routes
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.vault.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}${each.value.arn}"
  statement_id  = each.value.id
}

# ---------------------------------------------------------------------------
# Observability, Alarms & Budget Alerts
# ---------------------------------------------------------------------------

resource "aws_sns_topic" "alerts" {
  name              = "${local.prefix}-alerts"
  kms_master_key_id = aws_kms_key.alerts.arn
}

resource "aws_sns_topic_subscription" "alerts_email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "api_5xx" {
  alarm_name          = "${local.prefix}-api-5xx"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "5xx"
  namespace           = "AWS/ApiGateway"
  period              = 60
  statistic           = "Sum"
  threshold           = 5
  alarm_description   = "PassLuma ${var.environment} API Gateway 5XX errors detected."
  alarm_actions       = [aws_sns_topic.alerts.arn]
  dimensions          = { ApiId = aws_apigatewayv2_api.api.id }
}

resource "aws_cloudwatch_metric_alarm" "api_4xx_throttle" {
  alarm_name          = "${local.prefix}-api-4xx-spike"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "4xx"
  namespace           = "AWS/ApiGateway"
  period              = 60
  statistic           = "Sum"
  threshold           = 100
  alarm_description   = "Elevated 4XX/throttling rate on PassLuma ${var.environment} API Gateway."
  alarm_actions       = [aws_sns_topic.alerts.arn]
  dimensions          = { ApiId = aws_apigatewayv2_api.api.id }
}

resource "aws_cloudwatch_metric_alarm" "removal_errors" {
  alarm_name          = "${local.prefix}-account-removal-errors"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 900
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = "PassLuma ${var.environment} account removal worker failed."
  alarm_actions       = [aws_sns_topic.alerts.arn]
  dimensions          = { FunctionName = aws_lambda_function.account_removal.function_name }
}

resource "aws_cloudwatch_metric_alarm" "vault_errors" {
  alarm_name          = "${local.prefix}-vault-errors"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = "PassLuma ${var.environment} vault Lambda errors detected."
  alarm_actions       = [aws_sns_topic.alerts.arn]
  dimensions          = { FunctionName = aws_lambda_function.vault.function_name }
}

resource "aws_cloudwatch_metric_alarm" "email_auth_errors" {
  alarm_name          = "${local.prefix}-email-auth-errors"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = "PassLuma ${var.environment} email-auth Lambda errors detected."
  alarm_actions       = [aws_sns_topic.alerts.arn]
  dimensions          = { FunctionName = aws_lambda_function.email_auth.function_name }
}

resource "aws_cloudwatch_metric_alarm" "auth_email_message_errors" {
  count               = local.triggers_bound ? 1 : 0
  alarm_name          = "${local.prefix}-auth-email-message-errors"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = "PassLuma ${var.environment} Cognito CustomEmailSender Lambda failed."
  alarm_actions       = [aws_sns_topic.alerts.arn]
  dimensions          = { FunctionName = one(aws_lambda_function.auth_email_message).function_name }
}

resource "aws_cloudwatch_metric_alarm" "ses_bounce_rate" {
  count               = var.enable_ses_event_notifications ? 1 : 0
  alarm_name          = "${local.prefix}-ses-bounce-rate"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Reputation.BounceRate"
  namespace           = "AWS/SES"
  period              = 900
  statistic           = "Average"
  threshold           = 0.04
  alarm_description   = "PassLuma ${var.environment} SES bounce rate reached 4% (suspension risk at 5%)."
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "ses_complaint_rate" {
  count               = var.enable_ses_event_notifications ? 1 : 0
  alarm_name          = "${local.prefix}-ses-complaint-rate"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Reputation.ComplaintRate"
  namespace           = "AWS/SES"
  period              = 900
  statistic           = "Average"
  threshold           = 0.0008
  alarm_description   = "PassLuma ${var.environment} SES complaint rate reached 0.08% (suspension risk at 0.1%)."
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_budgets_budget" "spend" {
  name         = "${local.prefix}-account-spend"
  budget_type  = "COST"
  limit_amount = tostring(max(var.monthly_alert_thresholds_usd...))
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  dynamic "notification" {
    for_each = var.monthly_alert_thresholds_usd
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "ABSOLUTE_VALUE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}
