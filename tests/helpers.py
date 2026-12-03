"""Shared test helpers: certificates and hand-built server messages."""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqcscan.tls_probe import HRR_RANDOM, RECORD_ALERT, RECORD_HANDSHAKE


def make_certificate(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    common_name: str = "localhost",
    hash_algorithm: hashes.HashAlgorithm | None = None,
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hash_algorithm or hashes.SHA256())
    )


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def server_hello(group: int | None, *, retry: bool = True) -> bytes:
    """Build a ServerHello handshake message (an HRR when ``retry`` is True)."""
    extensions = struct.pack("!HHH", 0x002B, 2, 0x0304)
    if group is not None:
        extensions += struct.pack("!HHH", 0x0033, 2, group)
    random = HRR_RANDOM if retry else bytes(32)
    body = (
        struct.pack("!H", 0x0303)
        + random
        + b"\x00"  # empty session id echo
        + struct.pack("!H", 0x1301)
        + b"\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


def record(content_type: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", content_type, 0x0303, len(payload)) + payload


def alert(description: int) -> bytes:
    return record(RECORD_ALERT, bytes([2, description]))


def handshake_records(message: bytes, split_at: int | None = None) -> bytes:
    """Wrap a handshake message in one record, or two if ``split_at`` is given."""
    if split_at is None:
        return record(RECORD_HANDSHAKE, message)
    return record(RECORD_HANDSHAKE, message[:split_at]) + record(RECORD_HANDSHAKE, message[split_at:])


class FakeSocket:
    """Returns canned bytes from recv(), a few at a time, like a real socket can."""

    def __init__(self, data: bytes, chunk_size: int = 7) -> None:
        self._data = data
        self._chunk_size = chunk_size

    def recv(self, n: int) -> bytes:
        size = min(n, self._chunk_size)
        chunk, self._data = self._data[:size], self._data[size:]
        return chunk
