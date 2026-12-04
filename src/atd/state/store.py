"""Alert/incident stores (ATD-H-005).

Pluggable persistence so incidents survive across process() calls and restarts.
`InMemoryStore` for tests/ephemeral use; `JsonFileStore` for durable self-hosted
operation with no database (atomic writes via temp-file + os.replace). Swap in
SQLite/Redis/Postgres by implementing the same four methods.
"""
from __future__ import annotations

import json
import os
import tempfile
from abc import ABC, abstractmethod
from typing import Dict, List, Optional

from .incident import Incident


class AlertStore(ABC):
    @abstractmethod
    def get(self, incident_id: str) -> Optional[Incident]: ...

    @abstractmethod
    def put(self, incident: Incident) -> None: ...

    @abstractmethod
    def all(self) -> List[Incident]: ...

    @abstractmethod
    def delete(self, incident_id: str) -> None: ...


class InMemoryStore(AlertStore):
    def __init__(self) -> None:
        self._d: Dict[str, Incident] = {}

    def get(self, incident_id: str) -> Optional[Incident]:
        return self._d.get(incident_id)

    def put(self, incident: Incident) -> None:
        self._d[incident.incident_id] = incident

    def all(self) -> List[Incident]:
        return list(self._d.values())

    def delete(self, incident_id: str) -> None:
        self._d.pop(incident_id, None)


class JsonFileStore(AlertStore):
    def __init__(self, path: str) -> None:
        self.path = path
        self._cache: Dict[str, Incident] = {}
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            self._cache = {k: Incident.from_dict(v) for k, v in raw.items()}
        except (json.JSONDecodeError, OSError, TypeError):
            self._cache = {}   # corrupt/unreadable store starts empty rather than crashing

    def _save(self) -> None:
        d = os.path.dirname(os.path.abspath(self.path)) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({k: v.to_dict() for k, v in self._cache.items()}, fh)
            os.replace(tmp, self.path)         # atomic
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def get(self, incident_id: str) -> Optional[Incident]:
        return self._cache.get(incident_id)

    def put(self, incident: Incident) -> None:
        self._cache[incident.incident_id] = incident
        self._save()

    def all(self) -> List[Incident]:
        return list(self._cache.values())

    def delete(self, incident_id: str) -> None:
        if self._cache.pop(incident_id, None) is not None:
            self._save()
