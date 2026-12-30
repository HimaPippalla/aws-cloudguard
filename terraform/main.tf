terraform {
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}

provider "aws" { region = var.region }

variable "region" { default = "ap-south-1" }
variable "dry_run" { default = true }

data "aws_caller_identity" "me" {}

locals {
  trail_arn = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.me.account_id}:trail/cloudguard"
}

# Lab network and security group to test against
resource "aws_vpc" "lab" { cidr_block = "10.20.0.0/16" }

resource "aws_security_group" "lab" {
  name   = "cloudguard-lab"
  vpc_id = aws_vpc.lab.id
}

# CloudTrail
resource "aws_s3_bucket" "logs" {
  bucket_prefix = "cloudguard-logs-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*"
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn, "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}

resource "aws_cloudtrail" "main" {
  name                       = "cloudguard"
  s3_bucket_name             = aws_s3_bucket.logs.id
  enable_log_file_validation = true
  depends_on                 = [aws_s3_bucket_policy.logs]
}

# Remediation Lambda
data "archive_file" "fn" {
  type        = "zip"
  output_path = "${path.module}/fn.zip"
  source {
    content  = file("${path.module}/../remediate/handler.py")
    filename = "handler.py"
  }
}

resource "aws_iam_role" "fn" {
  name = "cloudguard-remediator"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "logs" {
  role       = aws_iam_role.fn.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "fix" {
  role = aws_iam_role.fn.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["s3:GetBucketTagging", "s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock",
      "ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress"]
      Resource = "*"
    }]
  })
}

resource "aws_lambda_function" "fn" {
  function_name    = "cloudguard-remediator"
  role             = aws_iam_role.fn.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.fn.output_path
  source_code_hash = data.archive_file.fn.output_base64sha256
  timeout          = 30
  environment {
    variables = { DRY_RUN = tostring(var.dry_run) }
  }
}

resource "aws_cloudwatch_event_rule" "risky" {
  name = "cloudguard-risky-changes"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = { eventName = ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules", "CreateBucket",
    "PutBucketAcl", "PutBucketPolicy", "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"] }
  })
}

resource "aws_cloudwatch_event_target" "fn" {
  rule = aws_cloudwatch_event_rule.risky.name
  arn  = aws_lambda_function.fn.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.risky.arn
}
