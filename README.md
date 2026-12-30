# AWS CloudGuard

Detects risky AWS changes, fixes them, and protects a demo API.

CloudTrail -> EventBridge -> Lambda (fix) | AI triage with human approval | WAF -> API Gateway

## Folders
- `remediate/` Lambda for public S3 buckets and world-open SSH/RDP
- `triage/` LLM agent that reads a finding and CloudTrail events
- `terraform/` VPC, security group, CloudTrail, Lambda, EventBridge, WAF
- `policies/` Service Control Policy
- `k8s/` hardened namespace for a model-serving stand-in

## Run
Use a test account only. Set a budget alert first.

    pip install -r requirements.txt pytest
    python -m pytest -q
    cd terraform && terraform init && terraform apply        # dry run by default
    terraform apply -var dry_run=false                        # enforce

Test the fix (dry run logs `would_fix`; events take a few minutes):

    aws ec2 authorize-security-group-ingress --group-id <lab_security_group> --protocol tcp --port 22 --cidr 0.0.0.0/0

Test WAF on your own endpoint only (expect 403 after the limit takes effect):

    for i in $(seq 1 300); do curl -s -o /dev/null -w "%{http_code}\n" <demo_url>; done

AI triage (needs ANTHROPIC_API_KEY; finding format is in `triage/agent.py`):

    python -m triage.agent finding.json

Posture scan: `pip install prowler && prowler aws`

SCP: attach `policies/scp.json` to a member account through AWS Organizations.
SCPs do not affect the management account. Apply after Terraform, because it blocks trail changes.

Kubernetes: `kind create cluster && kubectl apply -f k8s/lab.yaml`
NetworkPolicy enforcement depends on the cluster's network plugin, so verify it.

Clean up: `terraform destroy`

## Limits
Single account and region. The agent covers two resource types. Prowler results are converted to findings by hand.
