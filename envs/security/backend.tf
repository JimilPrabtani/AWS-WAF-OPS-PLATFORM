terraform {
  backend "s3" {
    # Supply bucket via terraform init -backend-config="bucket=..."
    key    = "envs/security/terraform.tfstate"
    region = "us-east-1"

    use_lockfile = true
    encrypt      = true
  }
}
