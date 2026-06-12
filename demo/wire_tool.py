"""
Guardian demo — the action surface.

This is what a real treasury system would expose. The @guardian.verify
decorator runs all six checks before the underlying function executes.
"""
from guardian.sdk import verify


@verify(tool="treasury.wire_transfer")
def execute_wire(amount: float, recipient: str):
    """The 'real' action — protected by Guardian."""
    print(f"\n  💸 WIRE EXECUTED")
    print(f"     amount    ${amount:,.2f}")
    print(f"     recipient {recipient}")
    print(f"     status    SENT\n")
    return {"status": "sent", "amount": amount, "recipient": recipient}
