resource "aws_s3_bucket" "revisions_backup" {
  bucket = "standardnotes-revisions-backup-${var.environment}"
}

resource "aws_s3_bucket_public_access_block" "revisions_backup" {
  bucket                  = aws_s3_bucket.revisions_backup.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "revisions_backup" {
  bucket = aws_s3_bucket.revisions_backup.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "revisions_backup" {
  bucket = aws_s3_bucket.revisions_backup.id

  rule {
    id     = "expire-old-backups"
    status = "Enabled"

    expiration {
      days = 90
    }
  }
}

data "aws_iam_policy_document" "revisions_backup_rw" {
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.revisions_backup.arn}/*"]
  }
}

resource "aws_iam_policy" "revisions_backup_rw" {
  name   = "revisions-backup-rw-${var.environment}"
  policy = data.aws_iam_policy_document.revisions_backup_rw.json
}
