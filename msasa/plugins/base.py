from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Protocol

from msasa.core.models import Finding


class BasePlugin(ABC):
    """
    Plugins enrich findings with additional context (NIST mapping, CVE weighting, etc.).
    """

    @abstractmethod
    def enrich(self, finding: Finding) -> Finding:
        """
        Return a new Finding with enriched fields.
        """
        raise NotImplementedError
