resource "aws_route53_zone" "relay" {
  name = var.domain
}

resource "aws_route53_health_check" "relay_v4" {
  for_each = var.regions

  ip_address        = aws_eip.relay[each.key].public_ip
  port              = 19876
  type              = "TCP"
  request_interval  = 30
  failure_threshold = 3

  tags = {
    Name = "minip2p-relay-${each.key}-v4"
  }
}

resource "aws_route53_health_check" "relay_v6" {
  for_each = var.regions

  ip_address        = aws_instance.relay[each.key].ipv6_addresses[0]
  port              = 19876
  type              = "TCP"
  request_interval  = 30
  failure_threshold = 3

  tags = {
    Name = "minip2p-relay-${each.key}-v6"
  }
}

resource "aws_route53_record" "relay_a" {
  for_each = var.regions

  zone_id         = aws_route53_zone.relay.zone_id
  name            = var.domain
  type            = "A"
  ttl             = 60
  records         = [aws_eip.relay[each.key].public_ip]
  set_identifier  = each.key
  health_check_id = aws_route53_health_check.relay_v4[each.key].id

  latency_routing_policy {
    region = each.key
  }
}

resource "aws_route53_record" "relay_aaaa" {
  for_each = var.regions

  zone_id         = aws_route53_zone.relay.zone_id
  name            = var.domain
  type            = "AAAA"
  ttl             = 60
  records         = [aws_instance.relay[each.key].ipv6_addresses[0]]
  set_identifier  = each.key
  health_check_id = aws_route53_health_check.relay_v6[each.key].id

  latency_routing_policy {
    region = each.key
  }
}
