"""TOTP correctness against the official RFC 6238 Appendix B test vectors."""
import base64

import pytest

from totp_gate.totp import generate_secret, provisioning_uri, totp_at, verify

# RFC 6238 vectors use the ASCII secret "12345678901234567890" (SHA-1).
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()

RFC_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


@pytest.mark.parametrize("at,expected", RFC_VECTORS)
def test_rfc6238_appendix_b_vectors(at, expected):
    assert totp_at(RFC_SECRET, at, digits=8) == expected


def test_six_digit_codes_are_zero_padded():
    assert len(totp_at(RFC_SECRET, 1111111109)) == 6
    assert totp_at(RFC_SECRET, 1111111109) == "081804"


def test_verify_accepts_current_and_adjacent_steps():
    at = 1111111111
    code = totp_at(RFC_SECRET, at)
    assert verify(RFC_SECRET, code, at=at) is not None
    assert verify(RFC_SECRET, code, at=at + 30) is not None  # one step late
    assert verify(RFC_SECRET, code, at=at + 90) is None  # too late


def test_verify_rejects_wrong_code():
    assert verify(RFC_SECRET, "000000", at=59) is None


def test_verify_tolerates_spaces_in_code():
    at = 1111111111
    code = totp_at(RFC_SECRET, at)
    spaced = f"{code[:3]} {code[3:]}"
    assert verify(RFC_SECRET, spaced, at=at) is not None


def test_generate_secret_is_base32_and_random():
    a, b = generate_secret(), generate_secret()
    assert a != b
    base64.b32decode(a)  # must not raise


def test_secret_decoding_is_forgiving():
    at = 59
    lowered = RFC_SECRET.lower()
    assert totp_at(lowered, at) == totp_at(RFC_SECRET, at)


def test_provisioning_uri_shape():
    uri = provisioning_uri("ABC234", "baran", issuer="JARVIS")
    assert uri.startswith("otpauth://totp/JARVIS:baran?")
    assert "secret=ABC234" in uri and "issuer=JARVIS" in uri
