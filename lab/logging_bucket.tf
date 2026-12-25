# Dedicated Logging Bucket — Closes the 3 remaining LOGGING_DISABLED findings.
# NOTE: Merge this file alongside your local lab/main.tf in C:\Users\Himanshu\Desktop\gcp-cspm-scanner\lab\,
# then attach the `logging { log_bucket = google_storage_bucket.cspm_logs.name }` block to each target bucket
# and run `terraform plan` to reconcile state before `terraform apply`.

resource "google_storage_bucket" "cspm_logs" {
  name                        = "${var.project_id}-cspm-access-logs"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  # Retention policy complements CIS GCP v2.0 2.3 (log bucket retention).
  retention_policy {
    retention_period = var.log_retention_days * 86400
  }

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age = var.log_retention_days + 30
    }
  }

  labels = {
    environment         = "lab"
    purpose             = "gcs-access-logs"
    criticality         = "high"
    data-classification = "internal"
  }
}

# Allow Google Cloud Storage log delivery group to write usage logs only (least privilege).
resource "google_storage_bucket_iam_member" "log_delivery_writer" {
  bucket = google_storage_bucket.cspm_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}

output "cspm_log_bucket_name" {
  description = "Attach this bucket name in each monitored bucket's logging {} block."
  value       = google_storage_bucket.cspm_logs.name
}

# Example snippet to add to each existing lab bucket (baseline, nohardening-cspm-lab, public-cspm-lab):
#
#   logging {
#     log_bucket        = google_storage_bucket.cspm_logs.name
#     log_object_prefix = "${each.key}/"
#   }
#
# Also note: Google Cloud recommends Data Access Cloud Audit Logs (CIS GCP v2.0 2.1)
# in addition to legacy GCS usage logs for production forensics.
