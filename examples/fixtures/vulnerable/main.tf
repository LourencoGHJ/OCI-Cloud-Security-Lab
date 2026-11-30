resource "aws_s3_bucket" "public_documents" {
  bucket = "example-public-documents"
  acl    = "public-read"
}

resource "aws_db_instance" "internet_database" {
  identifier            = "example-db"
  publicly_accessible   = true
  storage_encrypted     = false
  deletion_protection   = false
}

resource "aws_security_group" "wide_open" {
  name = "example-wide-open"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket_versioning" "unversioned" {
  bucket = "example-public-documents"
  versioning_configuration {
    status = "Disabled"
  }
}

resource "aws_s3_bucket_public_access_block" "weak" {
  bucket                  = "example-public-documents"
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = false
}
