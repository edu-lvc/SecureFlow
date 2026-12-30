"""Check catalog: what each infrastructure and agent check looks for and how to act on it."""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

_PATH = Path(__file__).resolve().parent / "data" / "checks.json"


@functools.lru_cache(maxsize=1)
def _catalog() -> Dict[str, Dict[str, Any]]:
    data = json.loads(_PATH.read_text(encoding="utf-8"))
    return {item["id"]: item for item in data["checks"]}


def get_check(check_id: str) -> Dict[str, Any]:
    """Return one definition. An unknown id is a programming error, so it raises."""
    return _catalog()[check_id]


def find_check(check_id: str) -> Optional[Dict[str, Any]]:
    return _catalog().get(check_id)


def list_checks(domain: Optional[str] = None) -> List[Dict[str, Any]]:
    return [item for item in _catalog().values() if domain in (None, item["domain"])]
