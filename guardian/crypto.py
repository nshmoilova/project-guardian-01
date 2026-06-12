"""
Guardian — Cryptographic primitives.

Three responsibilities:
  1. Ed25519 keypair (auto-generated on first run, cached to disk).
  2. JWS sign / verify using EdDSA.
  3. Canonical SHA-256 hashing of action params (for params_hash binding).

Hackathon caveats:
  - One signing key, no rotation. Production would use HSM + JWKS endpoint.
  - Key sits on disk in PEM. Production would be HSM-only.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


KEY_PATH = Path(__file__).parent / "authority_key.pem"
KID = "guardian-2026-01"
ALG = "EdDSA"


# ---------- key management ----------

def _ensure_key() -> None:
    """Generate signing key on first run."""
    if KEY_PATH.exists():
        return
    priv = Ed25519PrivateKey.generate()
    KEY_PATH.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _priv_pem() -> bytes:
    _ensure_key()
    return KEY_PATH.read_bytes()


def _pub_pem() -> bytes:
    _ensure_key()
    priv = serialization.load_pem_private_key(KEY_PATH.read_bytes(), password=None)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


# Cache key material on import — re-reading the file every call is slow.
PRIV_PEM = _priv_pem()
PUB_PEM = _pub_pem()


# ---------- sign / verify ----------

def sign_receipt(payload: dict) -> str:
    """Encode and sign a receipt payload. Returns the compact-JWS string."""
    return jwt.encode(payload, PRIV_PEM, algorithm=ALG, headers={"kid": KID})


def verify_receipt(token: str) -> dict:
    """
    Verify signature + expiry. Raises jwt.InvalidTokenError on failure.

    Does NOT check:
      - params_hash conformance     (callers must check vs actual call params)
      - revocation                  (callers must check live with the authority)
      - tool/method match           (callers must check vs the bound action)
      - scope constraints           (callers must check vs the actual values)

    This separation is intentional: signature is a hot path; the rest is policy.
    """
    return jwt.decode(token, PUB_PEM, algorithms=[ALG])


# ---------- canonical hashing ----------

def params_hash(params: dict) -> str:
    """
    Canonical sha256 of action parameters.

    CRITICAL: the agent and the verifier MUST hash the same way.
    Sort keys, no whitespace, UTF-8 — any deviation breaks the protocol.
    """
    # strip internal kwargs that shouldn't be part of the hash
    cleaned = {k: v for k, v in params.items() if not k.startswith("_")}
    canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
