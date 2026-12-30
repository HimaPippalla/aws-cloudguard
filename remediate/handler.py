"""Auto-remediation Lambda: public S3 buckets and world-open SSH/RDP."""
import json
import os

ADMIN_PORTS = (22, 3389)
WORLD = {"0.0.0.0/0", "::/0"}
FULL_BLOCK = dict(BlockPublicAcls=True, IgnorePublicAcls=True,
                  BlockPublicPolicy=True, RestrictPublicBuckets=True)


def _client(name):
    import boto3
    return boto3.client(name)


def _exempt(tags):
    return any(t["Key"] == "cloudguard:exempt" and t["Value"] == "true" for t in tags)


def block_public_s3(bucket, s3=None, dry_run=True):
    s3 = s3 or _client("s3")
    try:
        if _exempt(s3.get_bucket_tagging(Bucket=bucket)["TagSet"]):
            return "exempt"
    except Exception as e:
        if "NoSuchTagSet" not in str(e):
            raise
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except Exception as e:
        if "NoSuchPublicAccessBlockConfiguration" not in str(e):
            raise
        cfg = {}
    if all(cfg.get(k) for k in FULL_BLOCK):
        return "compliant"  # also stops our own change from looping
    if dry_run:
        return "would_fix"
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=FULL_BLOCK)
    return "fixed"


def _offending(perm):
    """Return only the world-open part of a rule that reaches an admin port."""
    proto = perm.get("IpProtocol")
    if proto != "-1":
        if proto not in ("tcp", "6"):
            return None
        if not any(perm["FromPort"] <= p <= perm["ToPort"] for p in ADMIN_PORTS):
            return None
    v4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") in WORLD]
    v6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") in WORLD]
    if not (v4 or v6):
        return None
    bad = {k: perm[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in perm}
    if v4:
        bad["IpRanges"] = v4
    if v6:
        bad["Ipv6Ranges"] = v6
    return bad


def close_admin_ports(group_id, ec2=None, dry_run=True):
    ec2 = ec2 or _client("ec2")
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    if _exempt(group.get("Tags", [])):
        return "exempt"
    bad = [b for b in map(_offending, group["IpPermissions"]) if b]
    if not bad:
        return "compliant"
    if dry_run:
        return "would_fix"
    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=bad)
    return "fixed"


def lambda_handler(event, context=None, clients=None):
    clients = clients or {}
    detail = event.get("detail", {})
    params = detail.get("requestParameters") or {}
    dry_run = os.getenv("DRY_RUN", "true").lower() != "false"
    if detail.get("errorCode"):
        result, target = "ignored_failed_call", None
    elif params.get("bucketName"):
        target = params["bucketName"]
        result = block_public_s3(target, clients.get("s3"), dry_run)
    elif params.get("groupId"):
        target = params["groupId"]
        result = close_admin_ports(target, clients.get("ec2"), dry_run)
    else:
        result, target = "ignored", None
    record = {"event": detail.get("eventName"), "target": target,
              "result": result, "actor": detail.get("userIdentity", {}).get("arn")}
    print(json.dumps(record))
    return record
