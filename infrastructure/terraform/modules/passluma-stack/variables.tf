variable "environment" {
  type        = string
  description = "Deployment environment slug (e.g., prod or staging)."
  validation {
    condition     = can(regex("^[a-z0-9-]{2,16}$", var.environment))
    error_message = "Use a short lowercase environment slug (2-16 chars)."
  }
}

variable "aws_region" {
  type        = string
  default     = "ap-south-1"
  description = "Target AWS region."
}

variable "aws_account_id" {
  type        = string
  description = "Expected 12-digit AWS account ID."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "Supply a valid 12-digit AWS account ID."
  }
}

variable "extension_id" {
  type        = string
  description = "Published Chrome Web Store extension ID for Cognito OAuth callback allowlisting."
  validation {
    condition     = can(regex("^[a-p]{32}$", var.extension_id))
    error_message = "Chrome extension IDs must be 32 lowercase characters from a-p."
  }
}

variable "ses_identity_arn" {
  type        = string
  description = "Verified SES domain or sender identity ARN in the target AWS region."
  validation {
    condition     = can(regex("^arn:aws:ses:[a-z0-9-]+:[0-9]{12}:identity/[^*?]+$", var.ses_identity_arn))
    error_message = "Provide a verified SES identity ARN without wildcards."
  }
}

variable "sender_email" {
  type        = string
  description = "Verified From email address for authentication and security notifications."
  validation {
    condition     = can(regex("^[^ @<>]+@[^ @<>]+$", var.sender_email))
    error_message = "Provide a sender email address without a display name."
  }
}

variable "ses_domain" {
  type        = string
  default     = null
  description = "Domain to manage via SESv2 DKIM identity when SES event notifications are enabled."
  validation {
    condition     = (var.ses_domain == null ? true : can(regex("^[a-z0-9.-]+\\.[a-z]{2,}$", var.ses_domain))) && (!var.enable_ses_event_notifications || var.ses_domain != null)
    error_message = "Provide a valid lowercase SES domain; event notifications require a managed domain identity."
  }
}

variable "manage_ses_domain" {
  type        = bool
  default     = true
  description = "Whether this stack owns the SES domain identity."
}

variable "ses_production_access" {
  type        = bool
  default     = true
  description = "True once SES production access is enabled; false restricts IAM sending to explicitly listed sandbox recipient ARNs."
}

variable "enable_ses_event_notifications" {
  type        = bool
  default     = false
  description = "Create a SES configuration set and notify the operational contact about bounces and complaints."
}

variable "ses_events_email" {
  type        = string
  default     = null
  description = "Mailbox for SES bounce and complaint alerts. Defaults to alert_email."
}

variable "ses_mail_from_domain" {
  type        = string
  default     = null
  description = "Optional custom MAIL FROM subdomain for the SES identity; publish the returned MX and SPF records in DNS."
  validation {
    condition     = (var.ses_mail_from_domain == null ? true : can(regex("^[a-z0-9.-]+\\.[a-z]{2,}$", var.ses_mail_from_domain))) && (var.ses_mail_from_domain == null || (var.ses_domain != null && endswith(var.ses_mail_from_domain, ".${var.ses_domain}")))
    error_message = "Provide a valid lowercase MAIL FROM subdomain of ses_domain."
  }
}

variable "security_email_recipient_identity_arns" {
  type        = list(string)
  default     = []
  description = "Explicit verified recipient ARNs when ses_production_access is false."
  validation {
    condition     = alltrue([for arn in var.security_email_recipient_identity_arns : can(regex("^arn:aws:ses:[a-z0-9-]+:[0-9]{12}:identity/[^*?]+$", arn))])
    error_message = "Use exact SES identity ARNs without wildcards."
  }
}

variable "inline_auth_pool_id" {
  type        = string
  default     = null
  description = "Existing Cognito user pool ID to bind Cognito Lambda triggers cleanly."
  validation {
    condition     = var.inline_auth_pool_id == null ? true : can(regex("^[a-z0-9-]+_[A-Za-z0-9]+$", var.inline_auth_pool_id))
    error_message = "Use the Cognito user pool ID matching the stack region."
  }
}

variable "inline_auth_client_id" {
  type        = string
  default     = null
  description = "Existing Cognito extension client ID for inline token scope customization."
  validation {
    condition     = var.inline_auth_client_id == null ? true : can(regex("^[a-z0-9]{1,128}$", var.inline_auth_client_id))
    error_message = "Use the Cognito app client ID."
  }
}

variable "trusted_browser_client_id" {
  type        = string
  default     = null
  description = "Existing Cognito trusted-browser app client ID."
  validation {
    condition     = var.trusted_browser_client_id == null ? true : can(regex("^[a-z0-9]{1,128}$", var.trusted_browser_client_id))
    error_message = "Use the trusted-browser Cognito client ID."
  }
}

variable "turnstile_secret_key" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Cloudflare Turnstile secret key enforced on /api/v1/auth/email/start when non-empty."
}

variable "turnstile_verify_url" {
  type        = string
  default     = null
  description = "Optional HTTPS URL serving the hosted Cloudflare Turnstile verification flow."
  validation {
    condition     = var.turnstile_verify_url == null ? true : startswith(var.turnstile_verify_url, "https://")
    error_message = "Turnstile verification URL must use HTTPS."
  }
}

variable "alert_email" {
  type        = string
  sensitive   = true
  description = "Email address subscribed to operational alarms and spend alerts."
}

variable "monthly_alert_thresholds_usd" {
  type        = list(number)
  default     = [25, 100, 250]
  description = "Monthly AWS spend notification thresholds in USD."
}

variable "api_throttling_rate_limit" {
  type        = number
  default     = 250
  description = "Steady-state API Gateway stage request rate limit."
}

variable "api_throttling_burst_limit" {
  type        = number
  default     = 500
  description = "Peak API Gateway stage burst request limit."
}

variable "log_retention_days" {
  type        = number
  default     = 90
  description = "CloudWatch log retention in days."
}

variable "deletion_protection_enabled" {
  type        = bool
  default     = true
  description = "Protect stateful DynamoDB tables and Cognito user pool against accidental deletion."
}

variable "enable_account_removal_worker" {
  type        = bool
  default     = true
  description = "Enable scheduled EventBridge sweep for pending shutdowns and 30-day removals."
}

variable "lambda_dist_dir" {
  type        = string
  description = "Path to built services/api/dist directory containing Lambda .zip artifacts."
}

variable "share_custom_domain" {
  type        = string
  default     = null
  description = "Optional custom HTTPS domain for public one-time share links (e.g. share.passluma.com)."
  validation {
    condition     = var.share_custom_domain == null ? true : can(regex("^[a-z0-9.-]+\\.[a-z]{2,}$", var.share_custom_domain))
    error_message = "Provide a valid lowercase domain name for share_custom_domain."
  }
}

variable "share_custom_domain_certificate_issued" {
  type        = bool
  default     = false
  description = "Set true after adding the ACM DNS validation CNAME so API Gateway attaches the custom share domain and emits shareLinkOrigin."
}

variable "api_custom_domain" {
  type        = string
  default     = null
  description = "Optional custom HTTPS domain for the PassLuma API (e.g. api.passluma.com)."
  validation {
    condition     = var.api_custom_domain == null ? true : can(regex("^[a-z0-9.-]+\\.[a-z]{2,}$", var.api_custom_domain))
    error_message = "Provide a valid lowercase domain name for api_custom_domain."
  }
}

variable "api_custom_domain_certificate_issued" {
  type        = bool
  default     = false
  description = "Set true after adding the ACM DNS validation CNAME so API Gateway attaches the custom API domain and switches DEVICE_API_ORIGIN and profileEndpoint."
}

variable "disable_execute_api_endpoint" {
  type        = bool
  default     = false
  description = "Set true once custom domains (and optional Cloudflare proxy) are active to disable the default execute-api endpoint."
}

variable "cloudflare_origin_secret" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Optional shared secret injected by Cloudflare Transform Rules (X-PassLuma-Origin-Secret) to reject direct-to-origin requests and trust CF-Connecting-IP."
}

variable "sync_hub_url" {
  type        = string
  default     = ""
  description = "Optional HTTPS origin of the Cloudflare Durable Objects real-time sync hub (e.g. https://sync.passluma.com)."
}

variable "sync_hub_secret" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Optional shared HMAC secret between services/api and services/sync-hub."
}

variable "mobile_auth_client_id" {
  type        = string
  default     = null
  description = "Existing PassLuma mobile Cognito app client ID, supplied on a second pass to bind inline_token_scopes without a Cognito trigger cycle."
  validation {
    condition     = var.mobile_auth_client_id == null ? true : can(regex("^[a-z0-9]{1,128}$", var.mobile_auth_client_id))
    error_message = "Use the existing Cognito mobile app client ID."
  }
}

variable "apple_app_id" {
  type        = string
  default     = "82CR736PX9.com.passluma.app"
  description = "Apple App ID (TEAMID.bundleId) verified by Apple App Attest on POST /api/v1/auth/email/start."
}

variable "apple_app_attest_allow_dev" {
  type        = bool
  default     = false
  description = "Allow Apple App Attest development AAGUID (appattestdevelop) in addition to production AAGUID. Must stay false in production."
}

variable "android_package_name" {
  type        = string
  default     = "com.passluma.app"
  description = "Android application package name verified by Google Play Integrity on POST /api/v1/auth/email/start."
}

variable "play_integrity_service_account_json" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Optional Google Cloud service account JSON for Play Integrity token decoding on mobile email auth."
}
