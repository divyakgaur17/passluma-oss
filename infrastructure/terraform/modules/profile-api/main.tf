terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "table_name" { type = string }
variable "table_arn" { type = string }
variable "issuer" { type = string }
variable "client_id" { type = string }
variable "trusted_browser_client_id" {
  type    = string
  default = ""
}
variable "mobile_client_id" {
  type    = string
  default = ""
}
variable "read_scope" { type = string }
variable "lambda_zip" { type = string }
variable "device_access_table_name" {
  type    = string
  default = ""
}
variable "device_access_table_arn" {
  type    = string
  default = ""
}

locals {
  name = "passluma-dev-profile"
}

resource "aws_iam_role" "profile" {
  name = local.name
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_cloudwatch_log_group" "profile" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 14
}

resource "aws_iam_role_policy" "profile" {
  role = aws_iam_role.profile.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      { Effect = "Allow", Action = "dynamodb:GetItem", Resource = var.table_arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.profile.arn}:*" }
      ], var.device_access_table_arn != "" ? [
      { Effect = "Allow", Action = "dynamodb:GetItem", Resource = var.device_access_table_arn }
    ] : [])
  })
}

resource "aws_lambda_function" "profile" {
  function_name    = local.name
  role             = aws_iam_role.profile.arn
  runtime          = "nodejs24.x"
  handler          = "profile.handler"
  filename         = var.lambda_zip
  source_code_hash = filebase64sha256(var.lambda_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = merge({
      POOL_ISSUER               = var.issuer
      APP_CLIENT_ID             = var.client_id
      TRUSTED_BROWSER_CLIENT_ID = var.trusted_browser_client_id
      MOBILE_CLIENT_ID          = var.mobile_client_id
      PROFILES_TABLE            = var.table_name
      }, var.device_access_table_name != "" ? {
      DEVICE_ACCESS_TABLE = var.device_access_table_name
    } : {})
  }
  depends_on = [aws_iam_role_policy.profile]
}

resource "aws_apigatewayv2_api" "accounts" {
  name          = local.name
  protocol_type = "HTTP"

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

resource "aws_apigatewayv2_authorizer" "account" {
  api_id           = aws_apigatewayv2_api.accounts.id
  name             = "passluma-account"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  jwt_configuration {
    issuer   = var.issuer
    audience = compact([var.client_id, var.trusted_browser_client_id, var.mobile_client_id])
  }
}

resource "aws_apigatewayv2_integration" "profile" {
  api_id                 = aws_apigatewayv2_api.accounts.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.profile.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "profile" {
  api_id               = aws_apigatewayv2_api.accounts.id
  route_key            = "GET /api/v1/user/me"
  target               = "integrations/${aws_apigatewayv2_integration.profile.id}"
  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.account.id
  authorization_scopes = [var.read_scope]
}

resource "aws_apigatewayv2_stage" "dev" {
  api_id      = aws_apigatewayv2_api.accounts.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 10
    throttling_rate_limit  = 5
  }
}

resource "aws_lambda_permission" "gateway" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.profile.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.accounts.execution_arn}/$default/GET/api/v1/user/me"
  statement_id  = "ProfileGetFromDevelopmentApi"
}

output "endpoint" { value = aws_apigatewayv2_api.accounts.api_endpoint }

output "api_id" { value = aws_apigatewayv2_api.accounts.id }
output "authorizer_id" { value = aws_apigatewayv2_authorizer.account.id }
output "execution_arn" { value = aws_apigatewayv2_api.accounts.execution_arn }
output "cors_allow_origins" { value = one(aws_apigatewayv2_api.accounts.cors_configuration).allow_origins }
