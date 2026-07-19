"""The approval gate: a pending-action queue unlocked by TOTP codes.

Flow:
    1. The agent hits a dangerous action and calls `gate.request(...)` —
       it gets back a short action id and pauses.
    2. The id + description is relayed to the human over any channel
       (Telegram, Slack, SMS — the gate is channel-agnostic).
    3. The human replies with the 6-digit code from their authenticator
       app; the relay calls `gate.approve(action_id, code)`.
    4. True → proceed. False → stay blocked.

Why TOTP instead of a plain "yes" reply: chat channels get hijacked,
sessions get replayed, and an LLM can be prompt-injected into believing
approval arrived. A valid TOTP code proves the approver *currently holds
the enrolled device* — it cannot be faked from message history.

Safety properties:
    - fail-closed: unknown id, expired request, wrong code → not approved
    - single-use: each request leaves the queue on approve/deny
    - replay-proof: a time step is never accepted twice (RFC 6238 §5.2)
    - thread-safe: a single lock guards the queue
"""
from __future__ import annotations

import secrets as _secrets
import threading
import time
from dataclasses import dataclass, field

from .totp import verify


@dataclass(frozen=True)
class PendingAction:
    """One action awaiting human approval."""

    id: str
    name: str
    detail: str
    requested_at: float
    expires_at: float


@dataclass
class ApprovalGate:
    """Channel-agnostic TOTP approval gate for dangerous actions.

    Args:
        secret: base32 TOTP secret (see `generate_secret`), enrolled in the
            approver's authenticator app.
        ttl_seconds: how long a request stays approvable. Default 300.
        window: accepted clock drift in TOTP periods. Default 1 (±30 s).
        clock: injectable time source, for tests.
    """

    secret: str
    ttl_seconds: float = 300.0
    window: int = 1
    clock: "callable" = time.time

    _pending: dict[str, PendingAction] = field(default_factory=dict, init=False)
    _last_used_step: int = field(default=-1, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def request(self, name: str, detail: str = "") -> PendingAction:
        """Register a dangerous action; returns it with a short unique id."""
        now = self.clock()
        with self._lock:
            self._prune(now)
            action = PendingAction(
                id=_secrets.token_hex(3),
                name=name,
                detail=detail,
                requested_at=now,
                expires_at=now + self.ttl_seconds,
            )
            self._pending[action.id] = action
            return action

    def pending(self) -> list[PendingAction]:
        """Unexpired requests, oldest first."""
        with self._lock:
            self._prune(self.clock())
            return sorted(self._pending.values(), key=lambda a: a.requested_at)

    def approve(self, action_id: str, code: str) -> bool:
        """Approve `action_id` with a TOTP `code`. Fail-closed on any doubt."""
        now = self.clock()
        with self._lock:
            self._prune(now)
            if action_id not in self._pending:
                return False
            step = verify(self.secret, code, at=now, window=self.window)
            if step is None or step <= self._last_used_step:
                return False
            self._last_used_step = step
            del self._pending[action_id]
            return True

    def deny(self, action_id: str) -> bool:
        """Drop a pending request without approving it."""
        with self._lock:
            return self._pending.pop(action_id, None) is not None

    def _prune(self, now: float) -> None:
        expired = [i for i, a in self._pending.items() if a.expires_at <= now]
        for i in expired:
            del self._pending[i]
