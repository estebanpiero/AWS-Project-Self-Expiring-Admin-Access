provider "aws" {
  # Must be the account and Region where IAM Identity Center is enabled
  # (organization instance -> management account, Identity Center home Region).
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "jit-admin"
      ManagedBy = "Terraform"
    }
  }
}
