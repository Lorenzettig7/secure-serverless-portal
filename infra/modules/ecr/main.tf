terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

resource "aws_ecr_repository" "profile" {
  name = "${var.project_prefix}-profile-lambda"
}

resource "aws_ecr_repository" "telemetry" {
  name = "${var.project_prefix}-telemetry-lambda"
}

resource "aws_ecr_repository" "findings" {
  name = "${var.project_prefix}-findings-lambda"
}

resource "aws_ecr_repository" "posture" {
  name = "${var.project_prefix}-posture-lambda"
}

resource "aws_ecr_repository" "auth_exchange" {
  name = "${var.project_prefix}-auth-exchange-lambda"
}

resource "aws_ecr_repository" "pii_scanner" {
  name = "${var.project_prefix}-pii-scanner-lambda"
}

resource "aws_ecr_repository" "macie_ingest" {
  name = "${var.project_prefix}-macie-ingest-lambda"
}
