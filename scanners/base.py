"""Abstract interface for deterministic CSPM scanners."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseScanner(ABC):
    """All scanners return a structured dictionary conforming to the v1 scan contract."""

    scanner_name: str
    scanner_version: str

    @abstractmethod
    def scan_project(self, project_id: str) -> dict[str, Any]:
        """Scan a single GCP project and return structured findings JSON."""
