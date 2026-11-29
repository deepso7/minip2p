terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.hub_region

  default_tags {
    tags = {
      project   = "minip2p"
      component = "relay"
      managed   = "opentofu"
    }
  }
}
