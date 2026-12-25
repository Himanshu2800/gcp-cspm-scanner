# CIS-GCP-5.1 — Ensure Cloud Storage Bucket Is Not Anonymously or Publicly Accessible
Control ID: CIS-GCP-5.1
Official CIS GCP Foundations Benchmark v2.0 / v3.0: YES (Section 5.1)
MITRE ATT&CK: T1530 (Data from Cloud Storage)
CWE: CWE-732 (Incorrect Permission Assignment for Critical Resource)

Requirement: Cloud Storage buckets must not grant IAM permissions to `allUsers` (anonymous internet access) or `allAuthenticatedUsers` (any Google account worldwide) unless explicitly approved for public website hosting.

Why it matters: Binding `roles/storage.objectViewer` or `roles/storage.admin` to `allUsers` allows unauthenticated enumeration and bulk download of objects, leading to data exposure and egress billing spikes. Note that policy metadata alone does not confirm whether confidential objects are actually stored inside the bucket.

Remediation:
Remove the public IAM binding using `gcloud storage buckets remove-iam-policy-binding gs://<BUCKET> --member=allUsers --role=<ROLE> --project=<PROJECT>` (or `allAuthenticatedUsers`), or delete the `google_storage_bucket_iam_member` block in Terraform and run `terraform plan`.

---

# CIS-GCP-5.2 — Ensure Cloud Storage Buckets Have Uniform Bucket-Level Access Enabled
Control ID: CIS-GCP-5.2
Official CIS GCP Foundations Benchmark v2.0 / v3.0: YES (Section 5.2)
MITRE ATT&CK: T1530
CWE: CWE-276

Requirement: Enable Uniform Bucket-Level Access (UBLA) so IAM policies alone govern access to the bucket and its objects, disabling legacy per-object ACLs.

Why it matters: Without UBLA, legacy object ACLs can conflict with bucket IAM policies and expose individual objects publicly even when IAM looks locked down.

Organization Policy Note: In project `gcp-cspm-scanner-508611`, an Organization Policy enforcing `constraints/storage.uniformBucketLevelAccess` prevents disabling UBLA and blocks legacy ACL creation. That is a **preventive guardrail** working in tandem with CSPM detection—do not weaken or bypass it to test legacy ACLs; cover `LEGACY_ACL_PUBLIC` and `UBLA_DISABLED` via mocked unit tests instead.

Remediation:
Enable UBLA via `gcloud storage buckets update gs://<BUCKET> --uniform-bucket-level-access --project=<PROJECT>` or set `uniform_bucket_level_access = true` in Terraform.

---

# GCP-GCS-BP-PAP — Public Access Prevention (Extended GCP Best Practice)
Control ID: GCP-GCS-BP-PAP
Official CIS GCP Foundations Benchmark v2.0 / v3.0: NO (Extended Best Practice; previously tagged CIS-GCP-5.3 in scanner v1 README)
Related CIS Control: CIS-GCP-5.1
CWE: CWE-284

Requirement: Enforce `public_access_prevention = "enforced"` explicitly on every private bucket rather than leaving it as `"inherited"`.

Why it matters: Public Access Prevention (PAP) provides an independent safety lock at the bucket or organization policy layer (`constraints/storage.publicAccessPrevention`). Even if someone accidentally grants `allUsers` via IAM, GCP blocks public requests while PAP is enforced.

Remediation:
Run `gcloud storage buckets update gs://<BUCKET> --public-access-prevention --project=<PROJECT>` or set `public_access_prevention = "enforced"` in Terraform.

---

# GCP-GCS-BP-VERSIONING — Object Versioning (Extended GCP Best Practice)
Control ID: GCP-GCS-BP-VERSIONING
Official CIS GCP Foundations Benchmark v2.0 / v3.0: NO (Extended Best Practice; previously tagged CIS-GCP-5.4 in scanner v1 README)
MITRE ATT&CK: T1485 / T1490 (Data Destruction / Inhibit System Recovery)
CWE: CWE-693

Requirement: Enable object versioning on Cloud Storage buckets storing important or state artifacts so overwritten or deleted objects remain recoverable.

Why it matters: Without versioning, an accidental delete or compromised credential executing object overwrites results in permanent data loss unless separate backups exist. Pair versioning with lifecycle rules to manage storage cost of noncurrent versions.

Remediation:
Run `gcloud storage buckets update gs://<BUCKET> --versioning --project=<PROJECT>` or add `versioning { enabled = true }` in Terraform.

---

# GCP-GCS-BP-LOGGING — Bucket Access Logging & Audit Logs (Extended GCP Best Practice)
Control ID: GCP-GCS-BP-LOGGING
Official CIS GCP Foundations Benchmark v2.0 / v3.0: NO (Extended Best Practice; previously tagged CIS-GCP-5.5 in scanner v1 README)
Related Official CIS Controls: CIS-GCP-2.1 (Cloud Audit Logs Data Access) and CIS-GCP-2.3 (Retention policies on log export buckets)
MITRE ATT&CK: T1562.008 (Impair Defenses: Disable or Modify Cloud Logs)
CWE: CWE-778

Requirement: Route bucket access/usage logs to a dedicated logging bucket configured with UBLA, enforced PAP, versioning, and a retention policy (see `lab/logging_bucket.tf`). Grant only `roles/storage.objectCreator` to `group:cloud-storage-analytics@google.com`.

Production Guidance: Google Cloud recommends **Cloud Audit Logs (Data Access logs for Cloud Storage)** for richer real-time forensic visibility alongside or instead of legacy GCS usage logs.

Remediation:
Create a dedicated log bucket (`gs://<PROJECT>-cspm-access-logs`) and attach `logging { log_bucket = "<LOG_BUCKET>" }` in Terraform, or run `gcloud storage buckets update gs://<BUCKET> --log-bucket=gs://<PROJECT>-cspm-access-logs --project=<PROJECT>`.

---

# Scanner Least-Privilege IAM Guidance
Control ID: GCP-IAM-LEAST-PRIVILEGE
Official CIS GCP Foundations Benchmark v2.0 / v3.0: Best Practice

Requirement: The CSPM scanner service account (`cspm-scanner`) only needs bucket metadata and IAM policy inspection (`storage.buckets.list`, `storage.buckets.get`, `storage.buckets.getIamPolicy`)—not permission to read object contents. Prefer `roles/iam.securityReviewer` plus `roles/storage.legacyBucketReader` (or a minimal custom role) instead of `roles/storage.objectViewer`. In CI/CD (GitHub Actions), prefer **Workload Identity Federation** over downloadable `key.json` service-account keys.
