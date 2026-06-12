"""
Guardian — Receipt schema (v0.1).

The Receipt is the protocol's only durable artifact. Everything else
(pending requests, revocations, audit chain) is derived from receipts.
"""
from __future__ import annotations
import time
import secrets
from typing import Optional, List
from pydantic import BaseModel, Field


# ---------- helpers ----------

def _ulid() -> str:
    """Good-enough sortable id for hackathon. Production should use real ULID."""
    return "rcpt_" + secrets.token_urlsafe(16)


def _now() -> int:
    return int(time.time())


def _exp_60s() -> int:
    return int(time.time()) + 60


# ---------- receipt payload ----------

class Subject(BaseModel):
    agent_id: str
    session_id: str
    parent_rcpt: Optional[str] = None  # for chain linkage


class Action(BaseModel):
    tool: str
    method: str = "execute"
    params_hash: str  # sha256:<hex> of canonical params


class Scope(BaseModel):
    amount_max_usd: Optional[float] = None
    counterparty_allowlist: Optional[List[str]] = None
    single_use: bool = True


class Context(BaseModel):
    intent: str
    agent_reasoning_hash: Optional[str] = None


class Approver(BaseModel):
    principal: str
    role: str
    method: str = "demo-login"
    approved_at: int


class ReceiptPayload(BaseModel):
    """The JWS payload. Signed by the Authority."""
    rcpt_v: str = "0.1"
    iss: str = "https://guardian.local"
    kid: str = "guardian-2026-01"
    jti: str = Field(default_factory=_ulid)
    iat: int = Field(default_factory=_now)
    exp: int = Field(default_factory=_exp_60s)

    sub: Subject
    act: Action
    scope: Scope
    context: Context
    approver: Optional[Approver] = None  # populated on approval


# ---------- API request/response shapes ----------

class ReceiptRequest(BaseModel):
    """What the agent POSTs to /request — before any human approval."""
    agent_id: str
    session_id: str
    tool: str
    params_hash: str
    scope: Scope
    intent: str
    parent_rcpt: Optional[str] = None


class PendingView(BaseModel):
    """Console-facing view of a pending request."""
    pending_id: str
    agent_id: str
    tool: str
    intent: str
    scope: Scope
    requested_at: int


class LiveReceiptView(BaseModel):
    """Console-facing view of a live (issued, not yet expired) receipt."""
    jti: str
    agent_id: str
    tool: str
    intent: str
    iat: int
    exp: int
    revoked: bool
