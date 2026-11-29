data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "relay" {
  for_each = var.regions

  name               = "minip2p-relay-node-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

data "aws_iam_policy_document" "relay_access" {
  for_each = var.regions

  statement {
    sid = "SsmAgentWithoutWildcardParameterRead"
    actions = [
      "ssm:DescribeAssociation",
      "ssm:GetDeployablePatchSnapshotForInstance",
      "ssm:GetDocument",
      "ssm:DescribeDocument",
      "ssm:GetManifest",
      "ssm:ListAssociations",
      "ssm:ListInstanceAssociations",
      "ssm:PutInventory",
      "ssm:PutComplianceItems",
      "ssm:PutConfigurePackageResult",
      "ssm:UpdateAssociationStatus",
      "ssm:UpdateInstanceAssociationStatus",
      "ssm:UpdateInstanceInformation",
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
      "ec2messages:AcknowledgeMessage",
      "ec2messages:DeleteMessage",
      "ec2messages:FailMessage",
      "ec2messages:GetEndpoint",
      "ec2messages:GetMessages",
      "ec2messages:SendReply",
    ]
    resources = ["*"]
  }

  statement {
    sid     = "ReadRelayKeysFromHubSSM"
    actions = ["ssm:GetParameter"]
    resources = [
      "arn:aws:ssm:${var.hub_region}:${data.aws_caller_identity.current.account_id}:parameter${var.ssm_prefix}/identity-key",
      "arn:aws:ssm:${var.hub_region}:${data.aws_caller_identity.current.account_id}:parameter${var.ssm_prefix}/mesh-key/${each.key}",
    ]
  }

  statement {
    sid = "CertbotRoute53Lookup"
    actions = [
      "route53:ListHostedZones",
      "route53:GetChange",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "CertbotRoute53Challenge"
    actions   = ["route53:ChangeResourceRecordSets"]
    resources = [aws_route53_zone.relay.arn]

    condition {
      test     = "ForAllValues:StringEquals"
      variable = "route53:ChangeResourceRecordSetsNormalizedRecordNames"
      values   = ["_acme-challenge.${var.domain}"]
    }

    condition {
      test     = "ForAllValues:StringEquals"
      variable = "route53:ChangeResourceRecordSetsRecordTypes"
      values   = ["TXT"]
    }
  }
}

resource "aws_iam_role_policy" "relay_access" {
  for_each = var.regions

  name   = "minip2p-relay-ssm-keys-and-acme"
  role   = aws_iam_role.relay[each.key].id
  policy = data.aws_iam_policy_document.relay_access[each.key].json
}

resource "aws_iam_instance_profile" "relay" {
  for_each = var.regions

  name = "minip2p-relay-node-${each.key}"
  role = aws_iam_role.relay[each.key].name
}
