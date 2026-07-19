"""ApprovalGate behavior with a fully controlled clock."""
import base64
import threading

from totp_gate import ApprovalGate
from totp_gate.totp import totp_at

SECRET = base64.b32encode(b"12345678901234567890").decode()


class FakeClock:
    def __init__(self, start=1_700_000_000.0):
        self.now = start

    def __call__(self):
        return self.now


def make_gate(**kwargs):
    clock = FakeClock()
    gate = ApprovalGate(secret=SECRET, clock=clock, **kwargs)
    return gate, clock


def code_at(clock):
    return totp_at(SECRET, clock.now)


def test_request_approve_roundtrip():
    gate, clock = make_gate()
    action = gate.request("delete_repo", "rm -rf legacy/")
    assert gate.pending()[0].name == "delete_repo"
    assert gate.approve(action.id, code_at(clock)) is True
    assert gate.pending() == []


def test_wrong_code_keeps_action_pending():
    gate, clock = make_gate()
    action = gate.request("send_email")
    assert gate.approve(action.id, "000000") is False
    assert len(gate.pending()) == 1


def test_unknown_id_is_rejected():
    gate, clock = make_gate()
    gate.request("kill_process")
    assert gate.approve("nope42", code_at(clock)) is False


def test_expired_request_cannot_be_approved():
    gate, clock = make_gate(ttl_seconds=300)
    action = gate.request("wire_money")
    clock.now += 301
    assert gate.approve(action.id, code_at(clock)) is False
    assert gate.pending() == []


def test_same_code_cannot_approve_two_actions():
    """Replay protection: one TOTP step approves at most one action."""
    gate, clock = make_gate()
    a = gate.request("action_a")
    b = gate.request("action_b")
    code = code_at(clock)
    assert gate.approve(a.id, code) is True
    assert gate.approve(b.id, code) is False  # same step replayed
    clock.now += 30
    assert gate.approve(b.id, code_at(clock)) is True  # next step works


def test_deny_removes_without_code():
    gate, _ = make_gate()
    action = gate.request("format_disk")
    assert gate.deny(action.id) is True
    assert gate.deny(action.id) is False
    assert gate.pending() == []


def test_pending_sorted_oldest_first():
    gate, clock = make_gate()
    first = gate.request("first")
    clock.now += 5
    second = gate.request("second")
    assert [a.id for a in gate.pending()] == [first.id, second.id]


def test_ids_are_unique_and_short():
    gate, _ = make_gate()
    ids = {gate.request(f"a{i}").id for i in range(50)}
    assert len(ids) == 50
    assert all(len(i) == 6 for i in ids)


def test_thread_safety_smoke():
    gate, clock = make_gate(ttl_seconds=10_000)
    errors = []

    def worker(n):
        try:
            for i in range(50):
                gate.request(f"w{n}-{i}")
                gate.pending()
        except Exception as e:  # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(gate.pending()) == 400
