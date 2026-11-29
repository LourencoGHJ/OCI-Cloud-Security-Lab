resource "aws_s3_bucket" "public_documents" {
  bucket = "example-public-documents"
  acl    = "public-read"
}

resource "aws_db_instance" "internet_database" {
  identifier          = "example-db"
  publicly_accessible = true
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
