data "aws_ami" "ubuntu" {
  for_each = var.regions

  region      = each.key
  most_recent = true
  owners      = ["099720109477"]

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-${var.architecture}-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

data "aws_ssm_parameter" "mesh_peer_id" {
  for_each = var.regions

  name            = "${var.ssm_prefix}/mesh-peer-id/${each.key}"
  with_decryption = false
}

locals {
  sorted_regions = sort(keys(var.regions))

  mesh_members = [
    for r in local.sorted_regions :
    "/ip4/${aws_eip.relay[r].public_ip}/udp/19877/quic-v1/p2p/${data.aws_ssm_parameter.mesh_peer_id[r].insecure_value}"
  ]

  relay_toml = join("\n", concat(
    [
      "key = \"/var/lib/minip2p-relay/identity.key\"",
      "hostname = \"${var.domain}\"",
      "",
      "[webtransport]",
      "cert = \"/etc/minip2p-relay/tls/fullchain.pem\"",
      "key = \"/etc/minip2p-relay/tls/privkey.pem\"",
      "",
      "[limits]",
      "max_circuit_bytes = ${var.max_circuit_bytes}",
      "",
      "[mesh]",
      "key = \"/var/lib/minip2p-relay/mesh.key\"",
      "members = [",
    ],
    [for member in local.mesh_members : "  \"${member}\","],
    [
      "]",
      "",
    ],
  ))
}

resource "aws_instance" "relay" {
  for_each = var.regions

  region                      = each.key
  ami                         = data.aws_ami.ubuntu[each.key].id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.relay[each.key].id
  vpc_security_group_ids      = [aws_security_group.relay[each.key].id]
  iam_instance_profile        = aws_iam_instance_profile.relay[each.key].name
  ipv6_address_count          = 1
  associate_public_ip_address = true
  user_data_replace_on_change = false

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    region            = each.key
    hub_region        = var.hub_region
    domain            = var.domain
    ssm_prefix        = var.ssm_prefix
    relay_version     = var.relay_version
    certbot_email     = var.certbot_email
    certbot_staging   = var.certbot_staging
    boot_stagger_secs = index(local.sorted_regions, each.key) * 90
    renew_hour        = format("%02d", each.value.renew_hour)
    relay_toml_b64    = base64encode(local.relay_toml)
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_size_gb
    encrypted   = true
  }

  tags = {
    Name = "minip2p-relay-${each.key}"
  }

  depends_on = [
    aws_route_table_association.relay,
    aws_vpc_security_group_egress_rule.all_v4,
    aws_vpc_security_group_egress_rule.all_v6,
    aws_iam_role_policy.relay_access,
  ]

  lifecycle {
    ignore_changes = [ami, user_data]
  }
}

resource "aws_eip_association" "relay" {
  for_each = var.regions

  region        = each.key
  instance_id   = aws_instance.relay[each.key].id
  allocation_id = aws_eip.relay[each.key].id
}
