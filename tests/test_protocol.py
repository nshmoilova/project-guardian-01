"""
Smoke tests for the core protocol.
Run with: pytest tests/ -v
"""
import pytest
from guardian.crypto import sign_receipt, verify_receipt, params_hash
from guardian.models import (
    ReceiptPayload, Subject, Action, Scope, Context, Approver,
)
import jwt
import time


def _make_payload(**overrides) -> ReceiptPayload:
    base = ReceiptPayload(
        sub=Subject(agent_id="test-bot", session_id="sess-1"),
        act=Action(tool="treasury.wire_transfer",
                   params_hash="sha256:" + "0" * 64),
        scope=Scope(amount_max_usd=1000),
        context=Context(intent="test"),
        approver=Approver(principal="user:test", role="approver",
                          approved_at=int(time.time())),
    )
    return base.model_copy(update=overrides)


def test_sign_and_verify_roundtrip():
    payload = _make_payload()
    token = sign_receipt(payload.model_dump())
    claims = verify_receipt(token)
    assert claims["jti"] == payload.jti
    assert claims["act"]["tool"] == "treasury.wire_transfer"


def test_tampered_signature_rejected():
    payload = _make_payload()
    token = sign_receipt(payload.model_dump())
    # flip a character in the signature
    tampered = token[:-2] + "AA"
    with pytest.raises(jwt.InvalidTokenError):
        verify_receipt(tampered)


def test_expired_receipt_rejected():
    payload = _make_payload(exp=int(time.time()) - 60)
    token = sign_receipt(payload.model_dump())
    with pytest.raises(jwt.ExpiredSignatureError):
        verify_receipt(token)


def test_params_hash_deterministic():
    a = params_hash({"amount": 100, "recipient": "x"})
    b = params_hash({"recipient": "x", "amount": 100})  # key order swapped
    assert a == b, "hash must be deterministic regardless of key order"


def test_params_hash_distinguishes_values():
    a = params_hash({"amount": 100})
    b = params_hash({"amount": 1000000})
    assert a != b, "different values must produce different hashes"


def test_params_hash_ignores_internal_kwargs():
    a = params_hash({"amount": 100, "recipient": "x"})
    b = params_hash({"amount": 100, "recipient": "x", "_receipt": "ignored"})
    assert a == b, "underscore-prefixed kwargs must be excluded from the hash"
