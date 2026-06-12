# Guardian

**The missing primitive for agentic AI.**

> Agents execute. Humans authorize.

Guardian is a cryptographic protocol that turns the hand-wavy "human approves"
step in agentic workflows into a real, scoped, time-bound, revocable receipt
that any action surface can verify before allowing an action to proceed.

## What you get in v0.1

- **Authority service** that issues signed JWS receipts on human approval
- **Console** for humans to approve, deny, and revoke
- **Agent SDK** (`@guardian.require`) — block until receipt obtained
- **Verifier SDK** (`@guardian.verify`) — enforce 6 checks before any action
- **Audit chain** view — every receipt, every approver, every revocation, linked
- **3 demo scenarios**: happy path, bait-and-switch, live revocation

## Run it

```bash
# 1. setup (~30s)
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. start the Authority + Console in one terminal
uvicorn guardian.authority:app --reload

# 3. in a second terminal, run a demo scenario
python -m demo.treasury_bot happy        # normal flow
python -m demo.treasury_bot baitswitch   # the bait-and-switch demo
python -m demo.treasury_bot revoke       # the live revocation demo

# 4. open the Console in a browser
open http://localhost:8000
```

The Console auto-refreshes every 2 seconds. When the agent runs, you'll see
a pending request appear. Click **Approve** to issue a receipt; the agent
proceeds. Click **Revoke** on a live receipt to halt mid-flight.

## The six checks the verifier enforces

Before any protected action runs, Guardian verifies:

1. **Signature** — receipt is signed by the Authority's Ed25519 key
2. **Expiry** — `now < exp` (default TTL: 60 seconds)
3. **Revocation** — live check against the Authority
4. **Tool match** — receipt's `act.tool` matches the function being called
5. **Params hash** — sha256 of actual params equals the hash committed in the receipt *(the killer check — prevents bait-and-switch)*
6. **Scope** — amount and counterparty constraints satisfied

Any check fails → `GuardianError` raised, action does not run.

## Run the tests

```bash
pip install pytest
pytest tests/ -v
```

## Project layout

```
guardian/
├── guardian/           # the package
│   ├── models.py       # Pydantic receipt schema
│   ├── crypto.py       # Ed25519 + JWS + canonical hashing
│   ├── store.py        # in-memory state (pending, receipts, revocations)
│   ├── authority.py    # FastAPI: API + Console routes
│   ├── sdk.py          # @require and @verify decorators
│   └── templates/      # Console HTML
├── demo/
│   ├── wire_tool.py    # protected action surface
│   └── treasury_bot.py # agent with 3 demo scenarios
├── tests/
│   └── test_protocol.py
└── requirements.txt
```

## What's next (post-hackathon)

- HSM-backed signing key with JWKS rotation
- WebAuthn-backed approver auth
- Multi-party quorums (2-of-N)
- Delegated authority for low-stakes / high-volume actions
- OpenTelemetry span emission for receipts
- Persistence (Postgres + row-level signing)

## Why not just OAuth?

Guardian is closer to a profile of RFC 8693 (OAuth Token Exchange) than to
something new — and that's a feature, not a weakness. The novelty is the
semantics, not the wire format:

| | OAuth / OBO | Guardian |
|---|---|---|
| Scope | Session-wide delegation | Per-action authorization |
| Binding | Scope grants | Parameter hash |
| Intent | Not represented | Committed in payload |
| Revocation | Practically irrevocable | Live-checked, mid-flight |

The four-line diff is what the agentic threat model requires that OAuth
wasn't designed for.

---

*Hackathon build · Team Guardian · v0.1*
