#!/usr/bin/env bash
# What is running that costs money by the hour? Prints "clean" when no session resource is left.
source "$(dirname "$0")/common.sh"
found=0
check() { # $1 = label, rest = aws command printing ids (empty = none)
  local label="$1"; shift
  local out; out="$(aws_text "$@" 2>/dev/null | tr '\t' ' ' | sed '/^None$/d;/^$/d')" || true
  if [[ -n "$out" ]]; then echo "RUNNING  $label: $out"; found=1; fi
}
check "EKS clusters"      eks list-clusters --query 'clusters[]'
check "EC2 instances"     ec2 describe-instances --filters Name=instance-state-name,Values=pending,running,stopping --query 'Reservations[].Instances[].InstanceId'
check "Session EBS volumes" ec2 describe-volumes --filters Name=tag:Stack,Values=session Name=tag:Project,Values=zero-trust-agentic --query 'Volumes[].VolumeId'
check "NAT gateways"      ec2 describe-nat-gateways --filter Name=state,Values=pending,available --query 'NatGateways[].NatGatewayId'
check "Elastic IPs"       ec2 describe-addresses --query 'Addresses[].PublicIp'
check "Load balancers"    elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerName'
check "VPC endpoints (interface)" ec2 describe-vpc-endpoints --filters Name=vpc-endpoint-type,Values=Interface --query 'VpcEndpoints[].VpcEndpointId'
check "WAF web ACLs"      wafv2 list-web-acls --scope REGIONAL --query 'WebACLs[?starts_with(Name, `zta`)].Name'
check "Safety timer schedules" scheduler list-schedules --name-prefix zta-safety --query 'Schedules[].Name'
if [[ "$found" == 0 ]]; then echo "clean: nothing billable by the hour is running in ${REGION}"; fi
