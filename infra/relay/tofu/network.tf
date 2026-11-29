locals {
  mesh_peer_pairs = merge([
    for region in keys(var.regions) : {
      for peer in keys(var.regions) :
      "${region}_from_${peer}" => {
        region = region
        peer   = peer
      }
      if region != peer
    }
  ]...)
}

resource "aws_vpc" "relay" {
  for_each = var.regions

  region                           = each.key
  cidr_block                       = each.value.vpc_cidr
  assign_generated_ipv6_cidr_block = true
  enable_dns_support               = true
  enable_dns_hostnames             = true

  tags = {
    Name = "minip2p-relay-${each.key}"
  }
}

resource "aws_internet_gateway" "relay" {
  for_each = var.regions

  region = each.key
  vpc_id = aws_vpc.relay[each.key].id

  tags = {
    Name = "minip2p-relay-${each.key}"
  }
}

resource "aws_subnet" "relay" {
  for_each = var.regions

  region                          = each.key
  vpc_id                          = aws_vpc.relay[each.key].id
  cidr_block                      = each.value.vpc_cidr
  ipv6_cidr_block                 = cidrsubnet(aws_vpc.relay[each.key].ipv6_cidr_block, 8, 0)
  map_public_ip_on_launch         = true
  assign_ipv6_address_on_creation = true

  tags = {
    Name = "minip2p-relay-${each.key}"
  }
}

resource "aws_route_table" "relay" {
  for_each = var.regions

  region = each.key
  vpc_id = aws_vpc.relay[each.key].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.relay[each.key].id
  }

  route {
    ipv6_cidr_block = "::/0"
    gateway_id      = aws_internet_gateway.relay[each.key].id
  }

  tags = {
    Name = "minip2p-relay-${each.key}"
  }
}

resource "aws_route_table_association" "relay" {
  for_each = var.regions

  region         = each.key
  subnet_id      = aws_subnet.relay[each.key].id
  route_table_id = aws_route_table.relay[each.key].id
}

resource "aws_eip" "relay" {
  for_each = var.regions

  region = each.key
  domain = "vpc"

  tags = {
    Name = "minip2p-relay-${each.key}"
  }
}

resource "aws_security_group" "relay" {
  for_each = var.regions

  region      = each.key
  name        = "minip2p-relay"
  description = "Public relay ports (19876 TCP/UDP) and peer-only mesh backbone (19877 UDP)"
  vpc_id      = aws_vpc.relay[each.key].id

  tags = {
    Name = "minip2p-relay-${each.key}"
  }
}

resource "aws_vpc_security_group_ingress_rule" "public_tcp_v4" {
  for_each = var.regions

  region            = each.key
  security_group_id = aws_security_group.relay[each.key].id
  ip_protocol       = "tcp"
  from_port         = 19876
  to_port           = 19876
  cidr_ipv4         = "0.0.0.0/0"
  description       = "Public relay TCP (IPv4)"
}

resource "aws_vpc_security_group_ingress_rule" "public_tcp_v6" {
  for_each = var.regions

  region            = each.key
  security_group_id = aws_security_group.relay[each.key].id
  ip_protocol       = "tcp"
  from_port         = 19876
  to_port           = 19876
  cidr_ipv6         = "::/0"
  description       = "Public relay TCP (IPv6)"
}

resource "aws_vpc_security_group_ingress_rule" "public_udp_v4" {
  for_each = var.regions

  region            = each.key
  security_group_id = aws_security_group.relay[each.key].id
  ip_protocol       = "udp"
  from_port         = 19876
  to_port           = 19876
  cidr_ipv4         = "0.0.0.0/0"
  description       = "Public relay QUIC and WebTransport (IPv4)"
}

resource "aws_vpc_security_group_ingress_rule" "public_udp_v6" {
  for_each = var.regions

  region            = each.key
  security_group_id = aws_security_group.relay[each.key].id
  ip_protocol       = "udp"
  from_port         = 19876
  to_port           = 19876
  cidr_ipv6         = "::/0"
  description       = "Public relay QUIC and WebTransport (IPv6)"
}

resource "aws_vpc_security_group_ingress_rule" "mesh_udp" {
  for_each = local.mesh_peer_pairs

  region            = each.value.region
  security_group_id = aws_security_group.relay[each.value.region].id
  ip_protocol       = "udp"
  from_port         = 19877
  to_port           = 19877
  cidr_ipv4         = "${aws_eip.relay[each.value.peer].public_ip}/32"
  description       = "Relay mesh backbone from ${each.value.peer}"
}

resource "aws_vpc_security_group_egress_rule" "all_v4" {
  for_each = var.regions

  region            = each.key
  security_group_id = aws_security_group.relay[each.key].id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
  description       = "Outbound IPv4"
}

resource "aws_vpc_security_group_egress_rule" "all_v6" {
  for_each = var.regions

  region            = each.key
  security_group_id = aws_security_group.relay[each.key].id
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
  description       = "Outbound IPv6"
}
