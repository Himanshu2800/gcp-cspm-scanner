"""Read-only GCP client factory."""

from __future__ import annotations

from typing import Any


def get_storage_client(project_id: str) -> Any:
    """Create a Google Cloud Storage client using ADC, WIF, or GOOGLE_APPLICATION_CREDENTIALS.

    Never embeds credentials in code. Recommended least-privilege roles:
      - roles/iam.securityReviewer
      - roles/storage.legacyBucketReader (metadata-only, no object read)
    """
    from google.cloud import storage

    return storage.Client(project=project_id)
