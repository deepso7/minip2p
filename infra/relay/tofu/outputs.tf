output "route53_zone_id" {
  description = "Route 53 hosted zone ID for the relay subdomain."
  value       = aws_route53_zone.relay.zone_id
}

output "route53_name_servers" {
  description = "Add these four NS records for the relay subdomain in Cloudflare."
  value       = aws_route53_zone.relay.name_servers
}

output "nodes" {
  description = "Per-region relay node metadata used by deploy.sh and operators."
  value = {
    for r in local.sorted_regions : r => {
      instance_id        = aws_instance.relay[r].id
      ipv4               = aws_eip.relay[r].public_ip
      ipv6               = aws_instance.relay[r].ipv6_addresses[0]
      backbone_peer_id   = data.aws_ssm_parameter.mesh_peer_id[r].insecure_value
      member             = "/ip4/${aws_eip.relay[r].public_ip}/udp/19877/quic-v1/p2p/${data.aws_ssm_parameter.mesh_peer_id[r].insecure_value}"
      health_check_id_v4 = aws_route53_health_check.relay_v4[r].id
      health_check_id_v6 = aws_route53_health_check.relay_v6[r].id
    }
  }
}

output "relay_toml" {
  description = "Shared relay.toml rendered from the active fleet."
  value       = local.relay_toml
}
