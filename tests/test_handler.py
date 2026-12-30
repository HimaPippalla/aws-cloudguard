from unittest.mock import MagicMock

from remediate.handler import block_public_s3, close_admin_ports, lambda_handler
from triage.agent import parse


def ec2_with(perm, tags=()):
    ec2 = MagicMock()
    ec2.describe_security_groups.return_value = {
        "SecurityGroups": [{"IpPermissions": [perm], "Tags": list(tags)}]}
    return ec2


SSH = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
       "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}]}


def test_revokes_only_world_cidr():
    ec2 = ec2_with(SSH)
    assert close_admin_ports("sg-1", ec2, dry_run=False) == "fixed"
    sent = ec2.revoke_security_group_ingress.call_args.kwargs["IpPermissions"]
    assert sent[0]["IpRanges"] == [{"CidrIp": "0.0.0.0/0"}]


def test_dry_run_changes_nothing():
    ec2 = ec2_with(SSH)
    assert close_admin_ports("sg-1", ec2) == "would_fix"
    ec2.revoke_security_group_ingress.assert_not_called()


def test_https_left_alone():
    perm = dict(SSH, FromPort=443, ToPort=443)
    assert close_admin_ports("sg-1", ec2_with(perm), dry_run=False) == "compliant"


def test_exempt_tag():
    tags = [{"Key": "cloudguard:exempt", "Value": "true"}]
    assert close_admin_ports("sg-1", ec2_with(SSH, tags), dry_run=False) == "exempt"


def test_s3_fixed():
    s3 = MagicMock()
    s3.get_bucket_tagging.return_value = {"TagSet": []}
    s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}
    assert block_public_s3("b", s3, dry_run=False) == "fixed"
    s3.put_public_access_block.assert_called_once()


def test_failed_call_ignored():
    event = {"detail": {"errorCode": "AccessDenied"}}
    assert lambda_handler(event)["result"] == "ignored_failed_call"


def test_bad_model_reply_never_fixes():
    assert parse("delete everything")["fix"] is False
