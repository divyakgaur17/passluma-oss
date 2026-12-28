terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "lambda_zip" { type = string }
locals { name = "passluma-dev-profile" }

resource "aws_dynamodb_table" "profiles" {
  name                        = local.name
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "subject"
  deletion_protection_enabled = true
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
}

resource "aws_iam_role" "confirmation" {
  name = "${local.name}-confirmation"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_cloudwatch_log_group" "confirmation" {
  name              = "/aws/lambda/${local.name}-confirmation"
  retention_in_days = 14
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
  function_name    = "${local.name}-confirmation"
  role             = aws_iam_role.confirmation.arn
  runtime          = "nodejs24.x"
  handler          = "confirm-profile.handler"
  filename         = var.lambda_zip
  source_code_hash = filebase64sha256(var.lambda_zip)
  timeout          = 5
  memory_size      = 256
  environment {
    variables = { PROFILES_TABLE = aws_dynamodb_table.profiles.name }
  }
  depends_on = [aws_iam_role_policy.confirmation]
}

output "confirmation_arn" { value = aws_lambda_function.confirmation.arn }

output "table_arn" { value = aws_dynamodb_table.profiles.arn }
output "table_name" { value = aws_dynamodb_table.profiles.name }
