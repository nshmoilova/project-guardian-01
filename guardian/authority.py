"""
Guardian — Authority service + Console.

Single FastAPI app serves both the protocol API and the human-facing Console.

API endpoints (used by agents and verifiers):
    POST /request                — agent asks for a receipt
    POST /approve/{pending_id}   — console approves a pending request
    POST /deny/{pending_id}      — console denies a pending request
    POST /revoke/{jti}           — console revokes a live receipt
    GET  /poll/{pending_id}      — agent polls until resolved
    GET  /check/{jti}            — verifier checks revocation status
    GET  /pubkey                 — verifier fetches the signing pubkey

Console routes (human-facing HTML):
    GET  /                       — pending list + live receipts
    GET  /chain                  — audit chain view
"""
from __future__ import annotations
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from .models import (
    ReceiptRequest, ReceiptPayload, Subject, Action, Context, Approver,
)
from .crypto import sign_receipt, PUB_PEM
from .store import store


app = FastAPI(title="Guardian", version="0.1.0")
TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


# ============================================================
# API endpoints
# ============================================================

@app.post("/request")
def request_receipt(req: ReceiptRequest):
    """Agent calls this to ask for human authorization."""
    pending_id = str(uuid.uuid4())
    store.add_pending(pending_id, req)
    return {"pending_id": pending_id, "status": "pending"}


@app.get("/poll/{pending_id}")
def poll(pending_id: str):
    """Agent polls until human approves, denies, or it times out."""
    p = store.get_pending(pending_id)
    if not p:
        raise HTTPException(404, "no such pending request")
    if p.denied:
        return {"status": "denied"}
    if p.resolved_jti:
        token = store.find_token_for_pending(pending_id)
        return {"status": "approved", "receipt": token, "jti": p.resolved_jti}
    return {"status": "pending"}


@app.post("/approve/{pending_id}")
def approve(pending_id: str, principal: str = "user:darian"):
    """Console (or API client) approves a pending request — issues a receipt."""
    p = store.get_pending(pending_id)
    if not p:
        raise HTTPException(404, "no such pending request")
    if p.denied or p.resolved_jti:
        raise HTTPException(409, "already resolved")

    req = p.request
    payload = ReceiptPayload(
        sub=Subject(
            agent_id=req.agent_id,
            session_id=req.session_id,
            parent_rcpt=req.parent_rcpt,
        ),
        act=Action(tool=req.tool, params_hash=req.params_hash),
        scope=req.scope,
        context=Context(intent=req.intent),
        approver=Approver(
            principal=principal,
            role="treasury-approver",
            approved_at=int(time.time()),
        ),
    )
    token = sign_receipt(payload.model_dump())
    store.add_receipt(payload.jti, token, payload, pending_id=pending_id)
    store.mark_pending_resolved(pending_id, payload.jti)
    return {"jti": payload.jti, "receipt": token}


@app.post("/deny/{pending_id}")
def deny(pending_id: str):
    """Console denies a pending request."""
    p = store.get_pending(pending_id)
    if not p:
        raise HTTPException(404, "no such pending request")
    store.mark_pending_denied(pending_id)
    return {"status": "denied"}


@app.post("/revoke/{jti}")
def revoke(jti: str):
    """Console revokes a live receipt — agent halts on next verify check."""
    ok = store.revoke(jti)
    if not ok:
        raise HTTPException(404, "no such receipt, or already revoked")
    return {"jti": jti, "revoked": True}


@app.get("/check/{jti}")
def check(jti: str):
    """Verifier polls this to detect mid-flight revocation."""
    rec = store.get_receipt(jti)
    if not rec:
        return {"jti": jti, "revoked": False, "known": False}
    return {"jti": jti, "revoked": rec.revoked_at is not None, "known": True}


@app.get("/pubkey")
def pubkey():
    """Verifier fetches this once on startup."""
    return {"kid": "guardian-2026-01", "pem": PUB_PEM.decode()}


# ============================================================
# Console (HTML) routes
# ============================================================

@app.get("/", response_class=HTMLResponse)
def console(request: Request):
    return TEMPLATES.TemplateResponse(
        "pending.html",
        {
            "request": request,
            "pending": store.all_pending(),
            "live": store.all_live_receipts(),
        },
    )


@app.get("/chain", response_class=HTMLResponse)
def chain(request: Request):
    return TEMPLATES.TemplateResponse(
        "chain.html",
        {
            "request": request,
            "receipts": store.chain_chronological(),
        },
    )


# HTML form posts (so the buttons can be plain forms, no JS required)

@app.post("/console/approve/{pending_id}", response_class=HTMLResponse)
def console_approve(pending_id: str):
    approve(pending_id)
    return RedirectResponse("/", status_code=303)


@app.post("/console/deny/{pending_id}", response_class=HTMLResponse)
def console_deny(pending_id: str):
    deny(pending_id)
    return RedirectResponse("/", status_code=303)


@app.post("/console/revoke/{jti}", response_class=HTMLResponse)
def console_revoke(jti: str):
    revoke(jti)
    return RedirectResponse("/", status_code=303)
