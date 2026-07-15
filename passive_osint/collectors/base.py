"""Abstract base class that every passive collector implements."""

from __future__ import annotations

from abc import ABC, abstractmethod

from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, TargetOrganization

logger = get_logger(__name__)


class BaseCollector(ABC):
    """Contract for a passive-only data collector.

    Implementations MUST:
      - never crash the overall run (catch and log their own errors)
      - use timeouts on every network call
      - respect the configured rate-limit delay between requests
      - tag every Asset they return with their source name
      - only call read-only / already-indexed endpoints
    """

    name: str = "base"

    def is_configured(self) -> bool:
        """Return True if this collector has what it needs to run.

        Collectors that need no credentials (crt.sh, DNS) always
        return True. API-backed collectors should check for the
        relevant key/secret here.
        """
        return True

    @abstractmethod
    def collect(self, target: TargetOrganization) -> list[Asset]:
        """Collect passive assets for a single target organization.

        Must never raise — internal errors should be caught, logged,
        and result in an empty (or partial) list being returned so the
        rest of the pipeline can continue.
        """
        raise NotImplementedError

    def safe_collect(self, target: TargetOrganization) -> list[Asset]:
        """Wrapper that guarantees collect() never takes down the run."""
        try:
            return self.collect(target)
        except Exception as exc:  # noqa: BLE001 - intentional broad guard
            logger.error(f"[{self.name}] collector failed for {target.domain}: {exc}")
            return []
