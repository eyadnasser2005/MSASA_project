from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from msasa.ingestors.schema import CanonicalRecord


class BaseIngestor(ABC):
    """
    Input-layer contract: every ingestor must normalize raw seed data into
    CanonicalRecord(Source, Relationship, Target).
    """

    @abstractmethod
    def load_records(self) -> List[CanonicalRecord]:
        """
        Load and normalize records from a source into CanonicalRecord objects.
        """
        raise NotImplementedError
