resource "aws_db_instance" "private_database" {
  identifier           = "example-private-db"
  publicly_accessible  = false
  storage_encrypted    = true
  deletion_protection  = true
}

resource "aws_security_group" "restricted" {
  name = "example-restricted"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}

resource "aws_s3_bucket_public_access_block" "protected" {
  bucket                  = "example-private-documents"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
