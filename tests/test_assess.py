from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from pqcscan.assess import Assessment, Finding, Readiness, Status, assess
from pqcscan.certificate import CertificateInfo, ConnectionInfo
from pqcscan.tls_probe import GROUPS, GroupProbeResult, Outcome

CLASSICAL_CERT = CertificateInfo(
    subject="example.com",
    issuer="Example CA",
    not_after=datetime(2027, 1, 1, tzinfo=timezone.utc),
    key_algorithm="ECDSA",
    key_size=256,
    curve="secp256r1",
    signature_algorithm="ECDSA_WITH_SHA256",
    post_quantum_key=False,
    post_quantum_signature=False,
)
PQ_CERT = replace(
    CLASSICAL_CERT,
    key_algorithm="ML-DSA-65",
    key_size=None,
    curve=None,
    signature_algorithm="ML-DSA-65",
    post_quantum_key=True,
    post_quantum_signature=True,
)


def connection(cert: CertificateInfo = CLASSICAL_CERT, version: str = "TLSv1.3") -> ConnectionInfo:
    return ConnectionInfo(
        tls_version=version, cipher="TLS_AES_128_GCM_SHA256", certificate=cert, verified=True
    )


def probes(supported: set[str], errors: frozenset[str] = frozenset()) -> list[GroupProbeResult]:
    results = []
    for group in GROUPS:
        if group.name in errors:
            outcome = Outcome.ERROR
        elif group.name in supported:
            outcome = Outcome.SUPPORTED
        else:
            outcome = Outcome.NOT_SUPPORTED
        results.append(GroupProbeResult(group, outcome, ""))
    return results


def finding(assessment: Assessment, check: str) -> Finding:
    return next(f for f in assessment.findings if f.check == check)


@pytest.mark.parametrize(
    ("supported", "cert", "expected"),
    [
        ({"X25519MLKEM768", "x25519"}, PQ_CERT, Readiness.READY),
        ({"X25519MLKEM768", "x25519"}, CLASSICAL_CERT, Readiness.TRANSITIONAL),
        ({"x25519"}, CLASSICAL_CERT, Readiness.NOT_READY),
        ({"X25519Kyber768Draft00", "x25519"}, CLASSICAL_CERT, Readiness.NOT_READY),
    ],
)
def test_readiness_levels(supported: set[str], cert: CertificateInfo, expected: Readiness) -> None:
    assert assess(connection(cert), probes(supported)).readiness is expected


def test_draft_kyber_only_is_a_warning() -> None:
    result = assess(connection(), probes({"X25519Kyber768Draft00"}))
    assert finding(result, "Key exchange").status is Status.WARN


def test_probe_errors_make_readiness_unknown_rather_than_failing() -> None:
    pq_names = {g.name for g in GROUPS if g.post_quantum}
    result = assess(connection(), probes({"x25519"}, errors=frozenset(pq_names)))
    assert result.readiness is Readiness.UNKNOWN
    assert finding(result, "Key exchange").status is Status.UNKNOWN


def test_tls12_fails() -> None:
    result = assess(connection(version="TLSv1.2"), probes(set()))
    assert finding(result, "TLS version").status is Status.FAIL
    assert result.has_failures


def test_short_rsa_key_fails() -> None:
    weak = replace(CLASSICAL_CERT, key_algorithm="RSA", key_size=1024, curve=None)
    assert finding(assess(connection(weak), probes(set())), "Certificate key").status is Status.FAIL


def test_sha1_signature_fails() -> None:
    old = replace(CLASSICAL_CERT, signature_algorithm="RSA_WITH_SHA1")
    assert finding(assess(connection(old), probes(set())), "CA signature").status is Status.FAIL


def test_unverified_certificate_fails() -> None:
    unverified = replace(connection(), verified=False, verify_error="self-signed certificate")
    result = assess(unverified, probes({"X25519MLKEM768"}))
    assert finding(result, "Certificate trust").status is Status.FAIL
    assert result.readiness is Readiness.TRANSITIONAL  # trust is reported separately


def test_classical_certificate_is_a_warning_not_a_failure() -> None:
    result = assess(connection(), probes({"X25519MLKEM768"}))
    assert finding(result, "Certificate key").status is Status.WARN
    assert not result.has_failures
