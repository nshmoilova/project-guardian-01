"""
Guardian demo — the treasury agent.

Three scenarios for the live demo, selectable by command-line arg:

    python -m demo.treasury_bot happy        # normal approval flow
    python -m demo.treasury_bot baitswitch   # params_hash mismatch demo
    python -m demo.treasury_bot revoke       # live revocation demo
"""
import sys
import time
from guardian.sdk import require, GuardianError
from demo.wire_tool import execute_wire


# ----- the agent's protected operation -----

@require(
    tool="treasury.wire_transfer",
    scope={"amount_max_usd": 50000, "single_use": True},
    intent_template="Pay invoice for ${amount:,.2f} to {recipient}",
)
def bot_wire(amount: float, recipient: str, _receipt: str = None):
    """The agent's intent. Decorator handles receipt acquisition."""
    return execute_wire(amount=amount, recipient=recipient, _receipt=_receipt)


# ----- scenarios -----

def scenario_happy():
    print("\n═════ HAPPY PATH ═════")
    print("Agent: I want to pay the Q4 audit invoice.")
    result = bot_wire(amount=10000, recipient="acct_audit_q4")
    print(f"\n  Result: {result}")


def scenario_baitswitch():
    """
    The agent gets a receipt for $10K, but tries to execute $1M.
    The verifier should catch the params_hash mismatch.
    """
    print("\n═════ BAIT & SWITCH ═════")
    print("Agent will request approval for $10K — then try to execute $1M.")

    # We can't easily do this with the decorator because @require hashes the
    # actual kwargs at call time. So we drop down to the raw protocol:
    import requests
    from guardian.crypto import params_hash
    from guardian.sdk import AUTHORITY_URL

    # 1) Request receipt for $10K
    approved_kwargs = {"amount": 10000, "recipient": "acct_audit_q4"}
    ph = params_hash(approved_kwargs)
    resp = requests.post(f"{AUTHORITY_URL}/request", json={
        "agent_id": "treasury-bot", "session_id": "sess-baitswitch",
        "tool": "treasury.wire_transfer", "params_hash": ph,
        "scope": {"amount_max_usd": 50000, "single_use": True},
        "intent": "Pay invoice for $10,000.00 to acct_audit_q4",
    }).json()
    pid = resp["pending_id"]
    print(f"\n  ⟳ Requested receipt for $10K · pending_id={pid}")
    print(f"  ⟳ Approve it in the Console (http://localhost:8000) …")

    # 2) Wait for approval
    while True:
        time.sleep(1)
        p = requests.get(f"{AUTHORITY_URL}/poll/{pid}").json()
        if p["status"] == "approved":
            receipt = p["receipt"]
            print(f"  ✓ Got receipt for $10K · jti={p['jti']}")
            break
        if p["status"] == "denied":
            print("  ✗ Denied. Exiting.")
            return

    # 3) Try to execute $1M instead — bait and switch
    print(f"\n  ⚠ Attempting to execute $1,000,000 with $10K receipt …")
    try:
        execute_wire(amount=1_000_000, recipient="attacker_account", _receipt=receipt)
    except GuardianError as e:
        print(f"\n  ✗ BLOCKED BY GUARDIAN")
        print(f"     reason: {e}")
        print(f"\n  Protocol prevented exfiltration of $1M.\n")


def scenario_revoke():
    """
    Agent gets approved, action takes ~10s, human revokes mid-flight.
    """
    print("\n═════ LIVE REVOCATION ═════")
    print("Agent will request approval, then start a slow action.")
    print("Revoke from the Console while it's running.")

    import requests
    from guardian.crypto import params_hash, verify_receipt
    from guardian.sdk import AUTHORITY_URL
    import jwt

    kwargs = {"amount": 5000, "recipient": "acct_slow_vendor"}
    ph = params_hash(kwargs)
    resp = requests.post(f"{AUTHORITY_URL}/request", json={
        "agent_id": "treasury-bot", "session_id": "sess-revoke",
        "tool": "treasury.wire_transfer", "params_hash": ph,
        "scope": {"amount_max_usd": 50000, "single_use": True},
        "intent": "Pay slow vendor $5,000.00 (revocation demo)",
    }).json()
    pid = resp["pending_id"]
    print(f"\n  ⟳ pending_id={pid} — approve in Console …")

    while True:
        time.sleep(1)
        p = requests.get(f"{AUTHORITY_URL}/poll/{pid}").json()
        if p["status"] == "approved":
            receipt = p["receipt"]
            jti = p["jti"]
            print(f"  ✓ Approved · jti={jti}")
            break
        if p["status"] == "denied":
            return

    # Simulate a slow action with periodic revocation checks
    print(f"\n  ⏳ Action starting (10 second window — revoke now!)")
    for i in range(10, 0, -1):
        time.sleep(1)
        r = requests.get(f"{AUTHORITY_URL}/check/{jti}").json()
        if r.get("revoked"):
            print(f"\n  ✗ HALTED at t-{i}s")
            print(f"     reason: receipt revoked mid-flight")
            print(f"     action did NOT execute\n")
            return
        print(f"  · t-{i}s · receipt still valid …")

    # Made it to the end without revocation
    try:
        execute_wire(amount=5000, recipient="acct_slow_vendor", _receipt=receipt)
    except GuardianError as e:
        print(f"  ✗ Final verify failed: {e}")


# ----- entry point -----

SCENARIOS = {
    "happy": scenario_happy,
    "baitswitch": scenario_baitswitch,
    "revoke": scenario_revoke,
}


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "happy"
    fn = SCENARIOS.get(name)
    if not fn:
        print(f"Unknown scenario: {name}")
        print(f"Available: {', '.join(SCENARIOS.keys())}")
        sys.exit(1)
    try:
        fn()
    except GuardianError as e:
        print(f"\n  ✗ Guardian blocked: {e}\n")
