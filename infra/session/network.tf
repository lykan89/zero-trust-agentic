data "aws_availability_zones" "available" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "terraform_remote_state" "persistent" {
  backend = "s3"
  config = {
    bucket = var.state_bucket
    key    = "persistent.tfstate"
    region = var.region
  }
}

locals {
  persistent = data.terraform_remote_state.persistent.outputs
  azs        = slice(data.aws_availability_zones.available.names, 0, 2)
}

# Two availability zones (EKS and the load balancer both require two), large private subnets because in Cilium ENI mode every pod
# gets a real VPC address, small public subnets for the load balancer and the single NAT gateway.
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "6.9.0"

  name = var.name
  cidr = var.vpc_cidr
  azs  = local.azs

  private_subnets = [cidrsubnet(var.vpc_cidr, 3, 0), cidrsubnet(var.vpc_cidr, 3, 1)]   # 10.40.0.0/19, 10.40.32.0/19
  public_subnets  = [cidrsubnet(var.vpc_cidr, 8, 96), cidrsubnet(var.vpc_cidr, 8, 97)] # 10.40.96.0/24, 10.40.97.0/24

  enable_nat_gateway      = true
  single_nat_gateway      = true # one NAT ($0.045/h) instead of one per zone
  enable_dns_hostnames    = true
  enable_dns_support      = true
  map_public_ip_on_launch = false

  manage_default_security_group  = true # the default security group allows nothing
  default_security_group_ingress = []
  default_security_group_egress  = []

  public_subnet_tags = {
    "kubernetes.io/role/elb" = 1
  }
  private_subnet_tags = {
    "kubernetes.io/role/internal-elb" = 1
  }
}

# S3 gateway endpoint: free, and image layers from ECR (stored in S3) skip the NAT gateway's per-GB charge.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = module.vpc.vpc_id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = module.vpc.private_route_table_ids
}

# Bedrock runtime interface endpoint, in one subnet only to keep it at $0.01/h.
resource "aws_security_group" "bedrock_endpoint" {
  count       = var.enable_bedrock_endpoint ? 1 : 0
  name        = "${var.name}-bedrock-endpoint"
  description = "HTTPS from inside the VPC to the Bedrock runtime endpoint"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description = "HTTPS from the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_vpc_endpoint" "bedrock_runtime" {
  count               = var.enable_bedrock_endpoint ? 1 : 0
  vpc_id              = module.vpc.vpc_id
  service_name        = "com.amazonaws.${var.region}.bedrock-runtime"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [module.vpc.private_subnets[0]]
  security_group_ids  = [aws_security_group.bedrock_endpoint[0].id]
  private_dns_enabled = true
}
