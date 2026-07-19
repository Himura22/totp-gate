"""totp-gate — human-in-the-loop TOTP approval for dangerous AI-agent actions."""
from .gate import ApprovalGate, PendingAction
from .totp import generate_secret, provisioning_uri, totp_at, verify

__all__ = [
    "ApprovalGate",
    "PendingAction",
    "generate_secret",
    "provisioning_uri",
    "totp_at",
    "verify",
]
__version__ = "0.1.0"
