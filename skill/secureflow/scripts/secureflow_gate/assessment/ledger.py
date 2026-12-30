"""Local evidence store with a hash-chained ledger.

Records live in ``.secureflow/assessments``. ``.secureflow/ledger.jsonl`` has one line per
record; every line includes the hash of the record and of the previous line. With
``SECUREFLOW_SIGNING_KEY`` set, lines also carry an HMAC, so rewriting the complete history
requires the key.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..locking import FileLock
from ..model import Status
from ..report import canonical_json
from .runner import ASSESSMENT_SCHEMA, collect_sources, policy_source
from .workspace import Workspace

KEY_VARIABLE = "SECUREFLOW_SIGNING_KEY"
GENESIS = "0" * 64
_ID = re.compile(r"^SFA-\d{8}T\d{6}Z-[0-9a-f]{8}$")

_ENTRY_FIELDS = {
    "seq": int, "id": str, "created_at": str, "overall_status": str, "finding_count": int, "review_count": int,
    "record_sha256": str, "prev": str, "hash": str,
}


class LedgerError(ValueError):
    pass


def _sha256(data: Any) -> str:
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def _signing_key() -> Optional[bytes]:
    value = os.environ.get(KEY_VARIABLE)
    if not value:
        return None
    if len(value) < 32:
        raise LedgerError("%s must have at least 32 characters" % KEY_VARIABLE)
    return value.encode("utf-8")


def _entry_hash(entry: Dict[str, Any]) -> str:
    return _sha256({key: value for key, value in entry.items() if key not in ("hash", "signature")})


def _write_atomic(path: Path, text: str) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(text.encode("utf-8"))
    os.replace(str(temporary), str(path))


class Store:
    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace
        self.root = workspace.root / ".secureflow"
        self.records = self.root / "assessments"
        self.ledger = self.root / "ledger.jsonl"

    # --- writing ---------------------------------------------------------------------------

    def save(self, record: Dict[str, Any]) -> Dict[str, Any]:
        key = _signing_key()
        self.records.mkdir(parents=True, exist_ok=True)
        ignore = self.root / ".gitignore"
        if not ignore.exists():
            # Records describe weaknesses, so they stay out of version control by default.
            ignore.write_text("*\n", encoding="utf-8")
        with FileLock(self.ledger):
            history = self.history()
            entry = {
                "seq": history[-1]["seq"] + 1 if history else 1,
                "id": record["id"],
                "created_at": record["created_at"],
                "profile": record["profile"],
                "overall_status": record["summary"]["overall_status"],
                "finding_count": record["summary"]["finding_count"],
                "review_count": record["summary"]["review_count"],
                "record_sha256": _sha256(record),
                "prev": history[-1]["hash"] if history else GENESIS,
            }
            entry["hash"] = _entry_hash(entry)
            if key:
                entry["signature"] = hmac.new(key, entry["hash"].encode("ascii"), hashlib.sha256).hexdigest()
            _write_atomic(self._path(record["id"]), json.dumps(record, indent=2, ensure_ascii=False) + "\n")
            with self.ledger.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    # --- reading ---------------------------------------------------------------------------

    def _path(self, record_id: str) -> Path:
        if not isinstance(record_id, str) or not _ID.match(record_id):
            raise LedgerError("Invalid assessment id: %s" % record_id)
        return self.records / (record_id + ".json")

    def history(self) -> List[Dict[str, Any]]:
        """Ledger entries, oldest first."""
        if not self.ledger.is_file():
            return []
        entries = []
        for number, line in enumerate(self.ledger.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise LedgerError("Ledger line %d is not valid JSON" % number) from exc
            if not isinstance(entry, dict) or not all(
                isinstance(entry.get(name), kind) for name, kind in _ENTRY_FIELDS.items()
            ):
                raise LedgerError("Ledger line %d is incomplete" % number)
            entries.append(entry)
        return entries

    def load(self, record_id: str) -> Dict[str, Any]:
        path = self._path(record_id)
        if not path.is_file():
            raise LedgerError("Assessment not found: %s" % record_id)
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LedgerError("Assessment %s is not valid JSON" % record_id) from exc
        if not isinstance(record, dict) or record.get("schema_version") != ASSESSMENT_SCHEMA:
            raise LedgerError("Assessment %s has an unsupported schema" % record_id)
        return record

    def latest(self, profile: Any = ..., before: Optional[str] = None) -> Optional[str]:
        """Newest id, optionally for one profile and older than another record."""
        entries = self.history()
        if before is not None:
            position = next((i for i, entry in enumerate(entries) if entry["id"] == before), len(entries))
            entries = entries[:position]
        for entry in reversed(entries):
            if profile is ... or entry.get("profile") == profile:
                return entry["id"]
        return None

    # --- verification ----------------------------------------------------------------------

    def verify_chain(self) -> List[str]:
        """Problems in the ledger; an empty list means the chain is intact."""
        key = _signing_key()
        problems: List[str] = []
        previous, expected = GENESIS, 1
        for entry in self.history():
            if entry["hash"] != _entry_hash(entry):
                problems.append("Entry %s was modified" % entry["seq"])
            if entry["prev"] != previous or entry["seq"] != expected:
                problems.append("Entry %s does not follow the previous entry" % entry["seq"])
            if key and _signature_state(entry, key) == "invalid":
                problems.append("Entry %s has an invalid signature" % entry["seq"])
            previous = entry["hash"]
            expected = entry["seq"] + 1 if isinstance(entry["seq"], int) else expected + 1
        return problems

    def verify(self, record_id: str, now: Optional[_dt.datetime] = None) -> Dict[str, Any]:
        """Decide whether a stored result can still be relied on.

        TAMPERED: the record or ledger was altered. STALE: an input changed since.
        EXPIRED: older than the evidence lifetime. TRUSTED: none of these.
        """
        moment = now or _dt.datetime.now(_dt.timezone.utc)
        record = self.load(record_id)
        problems = self.verify_chain()
        entry = next((item for item in self.history() if item["id"] == record_id), None)
        signature = "not_checked"
        if entry is None:
            problems.append("The assessment is not in the ledger")
        else:
            if entry["record_sha256"] != _sha256(record):
                problems.append("The assessment was modified after it was recorded")
            key = _signing_key()
            if key:
                signature = _signature_state(entry, key)
                if signature == "missing":
                    problems.append("The entry has no signature although a signing key is configured")
        sources = self._compare_sources(record) if not problems else {"changed": [], "added": [], "missing": []}
        expired = moment >= _dt.datetime.fromisoformat(record["expires_at"]) if not problems else False
        if problems:
            verdict = "TAMPERED"
        elif any(sources.values()):
            verdict = "STALE"
        elif expired:
            verdict = "EXPIRED"
        else:
            verdict = "TRUSTED"
        recorded = str(record.get("summary", {}).get("overall_status", Status.UNVERIFIED.value))
        # Old evidence cannot support a PASS. A FAIL stays until a new assessment clears it.
        keeps_status = verdict == "TRUSTED" or (verdict != "TAMPERED" and recorded == Status.FAIL.value)
        return {
            "id": record_id,
            "verdict": verdict,
            "recorded_status": recorded,
            "effective_status": recorded if keeps_status else Status.UNVERIFIED.value,
            "problems": problems,
            "signature": signature,
            "sources": sources,
            "expired": expired,
            "expires_at": record.get("expires_at"),
            "entry_hash": entry["hash"] if entry else None,
        }

    def _compare_sources(self, record: Dict[str, Any]) -> Dict[str, List[str]]:
        recorded: Dict[str, str] = {}
        current: Dict[str, str] = {}
        configured = {target.id: target for target in self.workspace.targets}
        if record.get("policy"):
            recorded[record["policy"]["path"]] = record["policy"]["sha256"]
        policy = policy_source(self.workspace)
        if policy:
            current[policy["path"]] = policy["sha256"]
        for item in record["targets"]:
            recorded.update({source["path"]: source["sha256"] for source in item["sources"]})
            target = configured.get(item["id"])
            if target is None or target.kind != item["kind"] or not target.path.exists():
                continue
            try:
                entries = collect_sources(self.workspace, target)
            except (ValueError, OSError, RuntimeError):
                continue
            current.update({source["path"]: source["sha256"] for source in entries})
        return {
            "changed": sorted(p for p in recorded if p in current and current[p] != recorded[p]),
            "added": sorted(set(current) - set(recorded)),
            "missing": sorted(set(recorded) - set(current)),
        }


def _signature_state(entry: Dict[str, Any], key: bytes) -> str:
    signature = entry.get("signature")
    if not isinstance(signature, str):
        return "missing"
    expected = hmac.new(key, str(entry["hash"]).encode("ascii", "replace"), hashlib.sha256).hexdigest()
    return "valid" if hmac.compare_digest(signature.encode("utf-8"), expected.encode("ascii")) else "invalid"
