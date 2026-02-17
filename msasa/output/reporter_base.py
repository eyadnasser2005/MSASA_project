from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterable, Union

from msasa.core.models import Finding


class ReporterBase(ABC):
    """
    Output-layer contract: any reporter/exporter writes Findings to an artifact.
    """

    @abstractmethod
    def export(self, findings: Iterable[Finding], out_path: Union[str, Path]) -> Path:
        raise NotImplementedError
