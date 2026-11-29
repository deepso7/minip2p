variable "state_bucket" {
  description = "S3 bucket name for OpenTofu remote state (set via TF_VAR_state_bucket)."
  type        = string
}

variable "hub_region" {
  description = "AWS region storing the SSM parameters under ssm_prefix."
  type        = string
  default     = "ap-south-1"
}

variable "regions" {
  description = "Map of AWS region name to per-region VPC CIDR and unique UTC renewal hour."
  type = map(object({
    vpc_cidr   = string
    renew_hour = number
  }))
  default = {
    "ap-south-1"   = { vpc_cidr = "10.81.0.0/24", renew_hour = 0 }
    "eu-central-1" = { vpc_cidr = "10.82.0.0/24", renew_hour = 2 }
    "us-east-1"    = { vpc_cidr = "10.83.0.0/24", renew_hour = 4 }
  }

  validation {
    condition     = alltrue([for r in values(var.regions) : r.renew_hour >= 0 && r.renew_hour <= 23 && floor(r.renew_hour) == r.renew_hour])
    error_message = "Every region renew_hour must be an integer between 0 and 23."
  }

  validation {
    condition     = length(distinct([for r in values(var.regions) : r.renew_hour])) == length(var.regions)
    error_message = "Every region must have a unique renew_hour so DNS-01 renewals never overlap."
  }
}

variable "domain" {
  description = "Public relay hostname delegated to Route 53."
  type        = string
  default     = "relay.minip2p.com"
}

variable "instance_type" {
  description = "EC2 instance type for every relay node."
  type        = string
  default     = "t4g.micro"
}

variable "architecture" {
  description = "CPU architecture matching instance_type (arm64 or amd64)."
  type        = string
  default     = "arm64"

  validation {
    condition     = contains(["arm64", "amd64"], var.architecture)
    error_message = "architecture must be arm64 or amd64."
  }
}

variable "root_volume_size_gb" {
  description = "Encrypted gp3 root volume size in GiB."
  type        = number
  default     = 16
}

variable "relay_version" {
  description = "minip2p-relay release version installed on newly created instances."
  type        = string
  default     = "0.15.0"
}

variable "max_circuit_bytes" {
  description = "Per-circuit byte cap in relay.toml (0 = unlimited)."
  type        = number
  default     = 0
}

variable "ssm_prefix" {
  description = "SSM Parameter Store prefix for relay keys and backbone peer IDs."
  type        = string
  default     = "/minip2p/relay"
}

variable "certbot_email" {
  description = "Optional contact email for ACME registration; empty registers without email."
  type        = string
  default     = ""
}

variable "certbot_staging" {
  description = "Use Let's Encrypt staging server (for dry-run testing without hitting rate limits)."
  type        = bool
  default     = false
}
