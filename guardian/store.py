"""
Guardian — In-memory store.

Hackathon-grade. Single process. No persistence across restarts.
Replace with SQLite/Postgres in production.
"""
from __future__ import annotations
import time
from dataclasses import dataclass, field
from typing import Optional, Dict, List
from .models import ReceiptRequest, ReceiptPayload


@dataclass
class ReceiptRecord:
    jti: str
    token: str                # the compact JWS
    payload: ReceiptPayload
    pending_id: Optional[str] # which pending request produced this receipt
    revoked_at: Optional[int] = None
    executed_at: Optional[int] = None


@dataclass
class PendingRecord:
    pending_id: str
    request: ReceiptRequest
    requested_at: int = field(default_factory=lambda: int(time.time()))
    resolved_jti: Optional[str] = None   # set when approved
    denied: bool = False


class Store:
    """All state lives here. Thread-safety is the FastAPI event loop's job
    in this hackathon — we accept the race window in /poll for simplicity."""

    def __init__(self) -> None:
        self._pending: Dict[str, PendingRecord] = {}
        self._receipts: Dict[str, ReceiptRecord] = {}
        self._chain: List[str] = []  # jti order of issuance

    # ---------- pending ----------

    def add_pending(self, pending_id: str, req: ReceiptRequest) -> None:
        self._pending[pending_id] = PendingRecord(pending_id=pending_id, request=req)

    def get_pending(self, pending_id: str) -> Optional[PendingRecord]:
        return self._pending.get(pending_id)

    def all_pending(self) -> Dict[str, PendingRecord]:
        return {pid: rec for pid, rec in self._pending.items()
                if rec.resolved_jti is None and not rec.denied}

    def mark_pending_resolved(self, pending_id: str, jti: str) -> None:
        if pending_id in self._pending:
            self._pending[pending_id].resolved_jti = jti

    def mark_pending_denied(self, pending_id: str) -> None:
        if pending_id in self._pending:
            self._pending[pending_id].denied = True

    # ---------- receipts ----------

    def add_receipt(self, jti: str, token: str, payload: ReceiptPayload,
                    pending_id: Optional[str]) -> None:
        self._receipts[jti] = ReceiptRecord(
            jti=jti, token=token, payload=payload, pending_id=pending_id,
        )
        self._chain.append(jti)

    def get_receipt(self, jti: str) -> Optional[ReceiptRecord]:
        return self._receipts.get(jti)

    def find_token_for_pending(self, pending_id: str) -> Optional[str]:
        p = self._pending.get(pending_id)
        if not p or not p.resolved_jti:
            return None
        rec = self._receipts.get(p.resolved_jti)
        return rec.token if rec else None

    def mark_executed(self, jti: str) -> None:
        if jti in self._receipts:
            self._receipts[jti].executed_at = int(time.time())

    # ---------- revocation ----------

    def revoke(self, jti: str) -> bool:
        rec = self._receipts.get(jti)
        if not rec or rec.revoked_at is not None:
            return False
        rec.revoked_at = int(time.time())
        return True

    def is_revoked(self, jti: str) -> bool:
        rec = self._receipts.get(jti)
        return bool(rec and rec.revoked_at is not None)

    # ---------- views ----------

    def all_live_receipts(self) -> List[ReceiptRecord]:
        """Receipts that are issued, not expired, and (optionally) not revoked."""
        now = int(time.time())
        out = []
        for jti in self._chain:
            rec = self._receipts[jti]
            if rec.payload.exp >= now:
                out.append(rec)
        return out

    def chain_chronological(self) -> List[ReceiptRecord]:
        return [self._receipts[jti] for jti in self._chain]


# module-level singleton — fine for single-process hackathon
store = Store()
