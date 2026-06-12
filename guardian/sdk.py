"""
Guardian — SDK.

Two decorators:
  @guardian.require   — agent-side. Requests a receipt, blocks for human.
  @guardian.verify    — action-surface-side. Enforces the 6 checks.

For the hackathon: synchronous, polls the Authority. Production would be
push-based with webhooks or websockets.
"""
from __future__ import annotations
import functools
import time
from typing import Callable, Any

import jwt
import requests

from .crypto import params_hash, verify_receipt


AUTHORITY_URL = "http://localhost:8000"
POLL_INTERVAL_SEC = 1.0
POLL_TIMEOUT_SEC = 60.0


class GuardianError(PermissionError):
    """Raised when Guardian blocks an action."""


def require(tool: str, scope: dict, intent_template: str,
            agent_id: str = "treasury-bot",
            session_id: str = "sess-demo"):
    """
    Agent-side decorator.

    Hashes the actual kwargs, requests a receipt for them, polls until the
    human approves/denies/timeout, then passes the token through to the
    wrapped function as `_receipt`.
    """
    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args, **kwargs) -> Any:
            ph = params_hash(kwargs)
            intent = intent_template.format(**kwargs)

            print(f"\n  ┌─ Guardian ─────────────────────────────────────")
            print(f"  │ agent      {agent_id}")
            print(f"  │ tool       {tool}")
            print(f"  │ intent     {intent}")
            print(f"  │ params_hash {ph[:24]}…")
            print(f"  │")
            print(f"  │ Requesting authorization …")
            print(f"  └────────────────────────────────────────────────")

            resp = requests.post(f"{AUTHORITY_URL}/request", json={
                "agent_id": agent_id,
                "session_id": session_id,
                "tool": tool,
                "params_hash": ph,
                "scope": scope,
                "intent": intent,
            })
            resp.raise_for_status()
            pending_id = resp.json()["pending_id"]
            print(f"  ⟳ pending_id={pending_id} — waiting for human …")

            deadline = time.time() + POLL_TIMEOUT_SEC
            while time.time() < deadline:
                time.sleep(POLL_INTERVAL_SEC)
                p = requests.get(f"{AUTHORITY_URL}/poll/{pending_id}").json()
                if p["status"] == "approved":
                    print(f"  ✓ approved · jti={p['jti']}")
                    return fn(*args, _receipt=p["receipt"], **kwargs)
                if p["status"] == "denied":
                    raise GuardianError("denied by human")
                # else: still pending, keep polling

            raise GuardianError(f"approval timed out after {POLL_TIMEOUT_SEC}s")

        return wrapper
    return decorator


def verify(tool: str):
    """
    Action-surface-side decorator.

    Enforces all six checks before letting the wrapped function run.
    Expects the receipt to arrive as the keyword argument `_receipt`.
    """
    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args, _receipt: str = None, **kwargs) -> Any:
            if not _receipt:
                raise GuardianError("no receipt presented")

            # CHECK 1+2: signature + expiry (PyJWT does both)
            try:
                claims = verify_receipt(_receipt)
            except jwt.InvalidTokenError as e:
                raise GuardianError(f"invalid receipt: {e}")

            jti = claims["jti"]

            # CHECK 3: revocation (live, per-call)
            r = requests.get(f"{AUTHORITY_URL}/check/{jti}").json()
            if r.get("revoked"):
                raise GuardianError(f"receipt revoked: jti={jti}")

            # CHECK 4: tool match
            if claims["act"]["tool"] != tool:
                raise GuardianError(
                    f"tool mismatch: receipt={claims['act']['tool']} call={tool}"
                )

            # CHECK 5: params_hash match — the killer check
            actual_hash = params_hash(kwargs)
            if claims["act"]["params_hash"] != actual_hash:
                raise GuardianError(
                    "params hash mismatch — bait-and-switch detected"
                )

            # CHECK 6: scope conformance
            scope = claims.get("scope", {})
            amax = scope.get("amount_max_usd")
            if amax is not None:
                amt = kwargs.get("amount")
                if amt is not None and amt > amax:
                    raise GuardianError(
                        f"scope exceeded: amount={amt} > max={amax}"
                    )
            allow = scope.get("counterparty_allowlist")
            if allow is not None:
                cp = kwargs.get("recipient")
                if cp is not None and cp not in allow:
                    raise GuardianError(
                        f"counterparty not in allowlist: {cp}"
                    )

            # All checks passed — execute.
            print(f"\n  ✓ Guardian verified · jti={jti} · executing …")
            return fn(*args, **kwargs)

        return wrapper
    return decorator
