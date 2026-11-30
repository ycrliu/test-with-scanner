resource "aws_s3_bucket" "share_links" {
  bucket = "standardnotes-share-links-${var.environment}"
}

resource "aws_s3_bucket_ownership_controls" "share_links" {
  bucket = aws_s3_bucket.share_links.id

  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "share_links" {
  depends_on = [aws_s3_bucket_ownership_controls.share_links]

  bucket = aws_s3_bucket.share_links.id
  acl    = "public-read"
}
