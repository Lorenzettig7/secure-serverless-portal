output "profile_repo_url" {
  value = aws_ecr_repository.profile.repository_url
}

output "telemetry_repo_url" {
  value = aws_ecr_repository.telemetry.repository_url
}

output "findings_repo_url" {
  value = aws_ecr_repository.findings.repository_url
}

output "posture_repo_url" {
  value = aws_ecr_repository.posture.repository_url
}

output "auth_exchange_repo_url" {
  value = aws_ecr_repository.auth_exchange.repository_url
}

output "pii_scanner_repo_url" {
  value = aws_ecr_repository.pii_scanner.repository_url
}

output "macie_ingest_repo_url" {
  value = aws_ecr_repository.macie_ingest.repository_url
}
