# Shared by the scripts in this folder. Works in Git Bash on Windows, macOS and Linux.
# Needs: terraform (>= 1.11) and the AWS CLI v2, signed in to your account (aws sts get-caller-identity works).
set -euo pipefail

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The account's home region (infra/README.md, "Region"). Not read from AWS_REGION, so a value left over in the window
# can never put the state in one region and the resources in another. The release workflow has it too (aws-region).
REGION="${ZTA_REGION:-ap-southeast-2}"
export AWS_REGION="$REGION" TF_VAR_region="$REGION"
export AWS_PAGER=""

# The AWS CLI on Windows ends lines with \r; strip it from every value we read.
aws_text() { aws "$@" --output text | tr -d '\r'; }

ACCOUNT_ID="$(aws_text sts get-caller-identity --query Account)"
STATE_BUCKET="zta-tfstate-${ACCOUNT_ID}"

tf_init() { # $1 = stack folder (persistent or session)
  terraform -chdir="$INFRA_DIR/$1" init -input=false -reconfigure \
    -backend-config="bucket=${STATE_BUCKET}" -backend-config="region=${REGION}" >/dev/null
  echo "terraform init: $1 (state in s3://${STATE_BUCKET}/$1.tfstate)"
}

my_cidr() {
  local ip
  ip="$(curl -fsS https://checkip.amazonaws.com | tr -d '\r\n ')"
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "could not read your public IP" >&2; exit 1; }
  echo "${ip}/32"
}

# The app image to run: APP_IMAGE_DIGEST if you set it, otherwise the newest tagged image in ECR (the release
# workflow pushes and signs one per commit to main).
newest_image_digest() {
  local d
  d="$(aws_text ecr describe-images --repository-name zta/app --filter tagStatus=TAGGED \
        --query 'sort_by(imageDetails,&imagePushedAt)[-1].imageDigest')"
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no image in ECR zta/app yet: run the release workflow first" >&2; exit 1; }
  echo "$d"
}

# The digest the running session uses (so extend/down do not switch images), else the newest.
current_image_digest() {
  local d
  d="$(terraform -chdir="$INFRA_DIR/session" output -raw app_image_digest 2>/dev/null | tr -d '\r')" || true
  if [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]]; then echo "$d"; else newest_image_digest; fi
}

# Variables every session command passes.
session_vars() { # $1 = image digest
  echo "-var=state_bucket=${STATE_BUCKET}" "-var=admin_cidr=$(my_cidr)" "-var=app_image_digest=$1"
}
