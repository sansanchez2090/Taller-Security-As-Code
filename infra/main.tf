# Infraestructura de ejemplo. No ejecutar terraform apply.
# Corregido: bucket S3 privado (ACL deshabilitadas, acceso público bloqueado),
# cifrado con KMS, versionado, ciclo de vida y solo tráfico TLS.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# Bucket
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "lab_data" {
  # Excepciones acotadas a ESTE recurso (ver docs/INFORME.md, sección 5).
  # Los motivos van en ASCII: Checkov en Windows decodifica mal las tildes.
  #checkov:skip=CKV_AWS_18:Los logs de acceso requieren un bucket de logs dedicado (cuenta log-archive) fuera del alcance del laboratorio; riesgo residual aceptado y documentado.
  #checkov:skip=CKV_AWS_144:La replicacion entre regiones es un control de disponibilidad/DR que exige segunda region, bucket replica y rol IAM; no hay requisito de DR para datos de laboratorio.
  #checkov:skip=CKV2_AWS_62:Las notificaciones de eventos necesitan un destino (SNS/SQS/Lambda) que no existe en este laboratorio; no aportan confidencialidad.
  bucket = "security-as-code-lab-public-example-123456"
}

# Deshabilita por completo las ACL: el propietario del bucket es dueño de todos
# los objetos y las ACL (incluida "public-read") dejan de evaluarse.
# Sustituye al antiguo aws_s3_bucket_acl con acl = "public-read".
resource "aws_s3_bucket_ownership_controls" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Bloqueo de acceso público a nivel de bucket (los cuatro controles activos).
resource "aws_s3_bucket_public_access_block" "lab_data" {
  bucket                  = aws_s3_bucket.lab_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# Cifrado en reposo con clave KMS gestionada por el cliente
# ---------------------------------------------------------------------------
resource "aws_kms_key" "lab_data" {
  description             = "Clave KMS para el bucket del laboratorio Security as Code"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableAccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "lab_data" {
  name          = "alias/security-as-code-lab-data"
  target_key_id = aws_kms_key.lab_data.key_id
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.lab_data.arn
    }
    bucket_key_enabled = true
  }
}

# ---------------------------------------------------------------------------
# Protección de datos: versionado y ciclo de vida
# ---------------------------------------------------------------------------
resource "aws_s3_bucket_versioning" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  rule {
    id     = "limpieza-versiones-y-cargas-incompletas"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }

  depends_on = [aws_s3_bucket_versioning.lab_data]
}

# ---------------------------------------------------------------------------
# Política del bucket: deniega cualquier acceso que no use TLS
# ---------------------------------------------------------------------------
resource "aws_s3_bucket_policy" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.lab_data.arn,
          "${aws_s3_bucket.lab_data.arn}/*",
        ]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      }
    ]
  })

  # El bloqueo de acceso público debe existir antes de adjuntar políticas.
  depends_on = [aws_s3_bucket_public_access_block.lab_data]
}
