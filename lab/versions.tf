terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  description = "Target GCP project ID (e.g., gcp-cspm-scanner-508611)"
  type        = string
}

variable "region" {
  description = "Default GCP region for lab storage buckets"
  type        = string
  default     = "us-central1"
}

variable "log_retention_days" {
  description = "Retention period in days for the dedicated GCS access-logging bucket"
  type        = number
  default     = 90
}
