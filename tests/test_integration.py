"""End-to-end tests against a real TLS stack (a local ``openssl s_server``).

The server is limited to x25519 and P-256, so these tests check that the probe
correctly reports a supported group, an unsupported classical group, and an
unsupported post-quantum group against real TLS code, not just hand-built bytes.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from helpers import make_certificate
from pqcscan.assess import Readiness
from pqcscan.cli import scan
from pqcscan.tls_probe import GROUPS, Outcome, probe_group

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed"),
]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("openssl s_server did not start")


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[int]:
    directory: Path = tmp_path_factory.mktemp("server")
    key = ec.generate_private_key(ec.SECP256R1())
    cert = make_certificate(key, "localhost")
    (directory / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (directory / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    port = _free_port()
    process = subprocess.Popen(
        [
            "openssl",
            "s_server",
            "-quiet",
            "-accept",
            str(port),
            "-cert",
            str(directory / "cert.pem"),
            "-key",
            str(directory / "key.pem"),
            "-tls1_3",
            "-groups",
            "X25519:P-256",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_port(port)
        yield port
    finally:
        process.terminate()
        process.wait(timeout=5)


def _group(name: str):  # type: ignore[no-untyped-def]
    return next(g for g in GROUPS if g.name == name)


@pytest.mark.parametrize(
    ("group_name", "expected"),
    [
        ("x25519", Outcome.SUPPORTED),
        ("secp256r1", Outcome.SUPPORTED),
        ("X25519MLKEM768", Outcome.NOT_SUPPORTED),
        ("SecP384r1MLKEM1024", Outcome.NOT_SUPPORTED),
    ],
)
def test_probe_against_real_server(tls_server: int, group_name: str, expected: Outcome) -> None:
    result = probe_group("127.0.0.1", tls_server, _group(group_name), server_name="localhost")
    assert result.outcome is expected, result.detail


def test_full_scan_of_classical_server(tls_server: int) -> None:
    report = scan("127.0.0.1", tls_server, timeout=3)
    assert report.connection is not None
    assert report.connection.tls_version == "TLSv1.3"
    assert report.connection.certificate.key_algorithm == "ECDSA"
    assert not report.connection.verified  # self-signed
    assert report.assessment is not None
    assert report.assessment.readiness is Readiness.NOT_READY


def test_unreachable_host_is_reported_not_raised() -> None:
    report = scan("127.0.0.1", _free_port(), timeout=1)
    assert report.assessment is None
    assert report.connection_error
