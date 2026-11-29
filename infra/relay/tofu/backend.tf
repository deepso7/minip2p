terraform {
  backend "s3" {
    bucket       = var.state_bucket
    key          = "minip2p/relay/terraform.tfstate"
    region       = var.hub_region
    encrypt      = true
    use_lockfile = true
  }
}
