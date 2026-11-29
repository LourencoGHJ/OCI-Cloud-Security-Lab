resource "aws_db_instance" "private_database" {
  identifier           = "example-private-db"
  publicly_accessible  = false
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
