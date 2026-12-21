# Image registry. Tags are immutable: a tag always means the same image (Kyverno still checks digests and
# signatures). Cosign v3 stores signatures as OCI referrers, not as tags, so immutable tags do not get in its way.
# Every push is scanned; only the 3 newest tagged images stay. The rule counts tagged images only, so signatures and
# SBOM attestations (untagged referrers) never use up one of the 3 places; ECR expires them within 24 hours of
# the image they belong to.
resource "aws_ecr_repository" "this" {
  for_each = toset(var.ecr_repositories)

  name                 = each.value
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }
}

resource "aws_ecr_lifecycle_policy" "this" {
  for_each   = aws_ecr_repository.this
  repository = each.value.name

  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep only the 3 newest tagged images (their signatures go with them)"
      selection = {
        tagStatus      = "tagged"
        tagPatternList = ["*"]
        countType      = "imageCountMoreThan"
        countNumber    = 3
      }
      action = { type = "expire" }
    }]
  })
}
